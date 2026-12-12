use anyhow::{Context, ensure};
use hickory_proto::{
    op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode},
    rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
    serialize::binary::{BinDecodable, BinEncodable, BinEncoder},
};

const UPSTREAM_PAYLOAD: u16 = 4096;

#[derive(Clone, Debug)]
pub struct ClientQuery {
    id: u16,
    op_code: OpCode,
    queries: Vec<Query>,
    recursion_desired: bool,
    checking_disabled: bool,
    authentic_data: bool,
    edns: bool,
    dnssec_ok: bool,
    client_payload: u16,
    server_payload: u16,
}

impl ClientQuery {
    #[must_use]
    pub fn new(message: &Message, server_payload: u16) -> Self {
        Self {
            id: message.metadata.id,
            op_code: message.metadata.op_code,
            queries: message.queries.clone(),
            recursion_desired: message.metadata.recursion_desired,
            checking_disabled: message.metadata.checking_disabled,
            authentic_data: message.metadata.authentic_data,
            edns: message.edns.is_some(),
            dnssec_ok: message
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            client_payload: message.max_payload(),
            server_payload,
        }
    }

    pub fn parse(packet: &[u8], server_payload: u16) -> Result<Self, Option<Vec<u8>>> {
        let Ok(message) = Message::from_vec(packet) else {
            return Err(Header::from_bytes(packet)
                .ok()
                .filter(|header| header.metadata.message_type == MessageType::Query)
                .and_then(|header| {
                    let mut reply = Message::error_msg(
                        header.metadata.id,
                        header.metadata.op_code,
                        ResponseCode::FormErr,
                    );
                    reply.metadata.recursion_desired = header.metadata.recursion_desired;
                    reply.to_vec().ok()
                }));
        };
        if message.metadata.message_type != MessageType::Query {
            return Err(None);
        }
        let query = Self::new(&message, server_payload);
        let code = if message.metadata.op_code != OpCode::Query {
            ResponseCode::NotImp
        } else if message.queries.len() != 1 {
            ResponseCode::FormErr
        } else if message.version() > 0 {
            ResponseCode::BADVERS
        } else {
            return Ok(query);
        };
        Err(query.error(code).to_vec().ok())
    }

    #[must_use]
    pub fn upstream_message(&self, ecs: ClientSubnet) -> Message {
        let mut message = Message::query();
        message.metadata.recursion_desired = self.recursion_desired;
        message.metadata.checking_disabled = self.checking_disabled;
        message.metadata.authentic_data = self.authentic_data;
        message.add_queries(self.queries.iter().cloned());
        let mut edns = Edns::new();
        edns.set_max_payload(UPSTREAM_PAYLOAD)
            .set_dnssec_ok(self.dnssec_ok);
        edns.options_mut().insert(EdnsOption::Subnet(ecs));
        message.set_edns(edns);
        message
    }

    pub fn reply(&self, mut response: Message) -> anyhow::Result<Message> {
        ensure!(
            response.metadata.message_type == MessageType::Response,
            "upstream sent a query instead of a response"
        );
        ensure!(
            response.metadata.op_code == OpCode::Query,
            "upstream changed the opcode"
        );
        ensure!(
            response.queries == self.queries,
            "upstream answered a different question"
        );
        response.metadata.id = self.id;
        response.metadata.recursion_desired = self.recursion_desired;
        response.queries.clone_from(&self.queries);
        response.signature = None;
        if self.edns {
            let edns = response.edns.get_or_insert_with(Edns::new);
            edns.options_mut().remove(EdnsCode::Subnet);
            edns.set_max_payload(self.server_payload);
        } else {
            ensure!(
                response.metadata.response_code.high() == 0,
                "upstream used an extended response code for a client without EDNS"
            );
            response.edns = None;
        }
        Ok(response)
    }

    #[must_use]
    pub fn error(&self, code: ResponseCode) -> Message {
        let mut reply = Message::error_msg(self.id, self.op_code, code);
        reply.metadata.recursion_desired = self.recursion_desired;
        reply.metadata.recursion_available = true;
        reply.add_queries(self.queries.iter().cloned());
        if self.edns {
            let mut edns = Edns::new();
            edns.set_max_payload(self.server_payload)
                .set_dnssec_ok(self.dnssec_ok);
            reply.set_edns(edns);
        }
        reply
    }

    pub fn wire(&self, message: &Message, udp: bool) -> anyhow::Result<Vec<u8>> {
        let mut buffer = Vec::with_capacity(512);
        let mut encoder = BinEncoder::new(&mut buffer);
        if udp {
            encoder.set_max_size(self.client_payload.min(self.server_payload));
        }
        message
            .emit(&mut encoder)
            .context("cannot encode the reply")?;
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};

    use super::*;

    const SERVER_PAYLOAD: u16 = 1232;

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    fn ecs(text: &str) -> ClientSubnet {
        ClientSubnet::from(text.parse::<ipnet::IpNet>().unwrap().trunc())
    }

    fn query(id: u16, qname: &str) -> Message {
        let mut message = Message::new(id, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name(qname), RecordType::A));
        message
    }

    fn with_edns(mut message: Message, payload: u16, dnssec_ok: bool) -> Message {
        let mut edns = Edns::new();
        edns.set_max_payload(payload).set_dnssec_ok(dnssec_ok);
        message.set_edns(edns);
        message
    }

    fn parse(message: &Message) -> ClientQuery {
        ClientQuery::parse(&message.to_vec().unwrap(), SERVER_PAYLOAD).unwrap()
    }

    fn response_to(request: &Message, answers: u8) -> Message {
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.metadata.recursion_desired = true;
        response.metadata.recursion_available = true;
        response.add_queries(request.queries.clone());
        for index in 0..answers {
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
                60,
                RData::A(A::new(10, 0, 0, index)),
            ));
        }
        response
    }

    fn subnets(message: &Message) -> Vec<ClientSubnet> {
        message.edns.as_ref().map_or_else(Vec::new, |edns| {
            edns.options()
                .as_ref()
                .iter()
                .filter_map(|(_, option)| match option {
                    EdnsOption::Subnet(subnet) => Some(*subnet),
                    _ => None,
                })
                .collect()
        })
    }

    #[test]
    fn a_plain_query_is_accepted() {
        let message = query(7, "example.com.");
        assert!(ClientQuery::parse(&message.to_vec().unwrap(), SERVER_PAYLOAD).is_ok());
    }

    #[test]
    fn responses_are_dropped_silently() {
        let message = response_to(&query(1, "example.com."), 0);
        let rejected = ClientQuery::parse(&message.to_vec().unwrap(), SERVER_PAYLOAD).unwrap_err();
        assert!(rejected.is_none());
    }

    #[test]
    fn unsupported_opcodes_get_notimp() {
        let mut message = query(9, "example.com.");
        message.metadata.op_code = OpCode::Update;
        let reply = ClientQuery::parse(&message.to_vec().unwrap(), SERVER_PAYLOAD)
            .unwrap_err()
            .unwrap();
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.id, 9);
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(reply.metadata.response_code, ResponseCode::NotImp);
    }

    #[test]
    fn a_query_needs_exactly_one_question() {
        let mut none = query(3, "example.com.");
        none.queries.clear();
        let mut two = query(4, "example.com.");
        two.add_query(Query::query(name("example.org."), RecordType::AAAA));
        for (message, id) in [(none, 3), (two, 4)] {
            let reply = ClientQuery::parse(&message.to_vec().unwrap(), SERVER_PAYLOAD)
                .unwrap_err()
                .unwrap();
            let reply = Message::from_vec(&reply).unwrap();
            assert_eq!(reply.metadata.id, id);
            assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);
        }
    }

    #[test]
    fn unsupported_edns_versions_get_badvers() {
        let mut message = with_edns(query(21, "example.com."), 1232, false);
        message.edns.as_mut().unwrap().set_version(1);
        let reply = ClientQuery::parse(&message.to_vec().unwrap(), SERVER_PAYLOAD)
            .unwrap_err()
            .unwrap();
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.id, 21);
        assert_eq!(u16::from(reply.metadata.response_code), 16);
        assert_eq!(reply.edns.as_ref().unwrap().version(), 0);
    }

    #[test]
    fn garbage_with_a_readable_header_gets_formerr() {
        let mut packet = query(0x1234, "example.com.").to_vec().unwrap();
        packet.truncate(20);
        let reply = ClientQuery::parse(&packet, SERVER_PAYLOAD)
            .unwrap_err()
            .unwrap();
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.id, 0x1234);
        assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);
        assert!(reply.metadata.recursion_desired);
    }

    #[test]
    fn unreadable_packets_are_dropped() {
        assert!(
            ClientQuery::parse(&[1, 2, 3], SERVER_PAYLOAD)
                .unwrap_err()
                .is_none()
        );
        assert!(
            ClientQuery::parse(&[], SERVER_PAYLOAD)
                .unwrap_err()
                .is_none()
        );
    }

    #[test]
    fn upstream_queries_carry_only_the_static_ecs() {
        let mut message = with_edns(query(5, "example.com."), 512, true);
        message
            .edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Subnet(ecs("9.9.9.0/24")));
        message
            .edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(65001, vec![1, 2, 3]));
        message.metadata.checking_disabled = true;

        let upstream = parse(&message).upstream_message(ecs("183.248.6.0/24"));
        assert_eq!(subnets(&upstream), [ecs("183.248.6.0/24")]);
        let edns = upstream.edns.as_ref().unwrap();
        assert_eq!(edns.options().as_ref().len(), 1);
        assert!(edns.flags().dnssec_ok);
        assert_eq!(edns.max_payload(), UPSTREAM_PAYLOAD);
        assert!(upstream.metadata.recursion_desired);
        assert!(upstream.metadata.checking_disabled);
        assert_eq!(upstream.queries, message.queries);
    }

    #[test]
    fn upstream_queries_get_ecs_even_without_client_edns() {
        let upstream = parse(&query(5, "example.com.")).upstream_message(ecs("123.156.124.0/24"));
        assert_eq!(subnets(&upstream), [ecs("123.156.124.0/24")]);
        assert!(!upstream.edns.as_ref().unwrap().flags().dnssec_ok);
    }

    #[test]
    fn ecs_host_bits_are_zeroed() {
        let subnet = ecs("183.248.6.77/24");
        assert_eq!(subnet.addr(), IpAddr::V4(Ipv4Addr::new(183, 248, 6, 0)));
        assert_eq!(subnet.source_prefix(), 24);
        assert_eq!(subnet.scope_prefix(), 0);
    }

    #[test]
    fn replies_restore_the_client_view() {
        let request = with_edns(query(0x4242, "ExAmPlE.com."), 1400, false);
        let client = parse(&request);
        let upstream = client.upstream_message(ecs("183.248.6.0/24"));

        let mut response = response_to(&upstream, 1);
        response.metadata.id = 0;
        let mut edns = Edns::new();
        edns.set_max_payload(512);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                IpAddr::V4(Ipv4Addr::new(183, 248, 6, 0)),
                24,
                24,
            )));
        edns.options_mut()
            .insert(EdnsOption::Unknown(65002, vec![9]));
        response.set_edns(edns);

        let reply = client.reply(response).unwrap();
        assert_eq!(reply.metadata.id, 0x4242);
        assert_eq!(reply.queries, request.queries);
        assert_eq!(reply.answers.len(), 1);
        assert!(subnets(&reply).is_empty());
        let edns = reply.edns.as_ref().unwrap();
        assert_eq!(edns.max_payload(), SERVER_PAYLOAD);
        assert_eq!(edns.options().as_ref().len(), 1);
    }

    #[test]
    fn replies_without_client_edns_have_no_opt() {
        let client = parse(&query(1, "example.com."));
        let upstream = client.upstream_message(ecs("183.248.6.0/24"));
        let mut response = response_to(&upstream, 1);
        response.set_edns(Edns::new());
        let reply = client.reply(response).unwrap();
        assert!(reply.edns.is_none());
    }

    #[test]
    fn replies_with_client_edns_always_have_opt() {
        let client = parse(&with_edns(query(1, "example.com."), 1232, false));
        let upstream = client.upstream_message(ecs("183.248.6.0/24"));
        let reply = client.reply(response_to(&upstream, 1)).unwrap();
        assert!(reply.edns.is_some());
    }

    #[test]
    fn extended_response_codes_need_client_edns() {
        let plain = parse(&query(1, "example.com."));
        let mut response = response_to(&plain.upstream_message(ecs("1.2.3.0/24")), 0);
        response.metadata.response_code = ResponseCode::BADVERS;
        assert!(plain.reply(response.clone()).is_err());

        let edns = parse(&with_edns(query(1, "example.com."), 1232, false));
        assert!(edns.reply(response).is_ok());
    }

    #[test]
    fn mismatched_responses_are_rejected() {
        let client = parse(&query(1, "example.com."));
        let upstream = client.upstream_message(ecs("183.248.6.0/24"));

        let other = response_to(&query(1, "example.org."), 1);
        assert!(client.reply(other).is_err());

        let mut not_a_response = response_to(&upstream, 1);
        not_a_response.metadata.message_type = MessageType::Query;
        assert!(client.reply(not_a_response).is_err());

        let mut wrong_opcode = response_to(&upstream, 1);
        wrong_opcode.metadata.op_code = OpCode::Notify;
        assert!(client.reply(wrong_opcode).is_err());

        let mut no_question = response_to(&upstream, 1);
        no_question.queries.clear();
        assert!(client.reply(no_question).is_err());
    }

    #[test]
    fn error_replies_echo_the_question_and_edns_presence() {
        let plain = parse(&query(11, "example.com."));
        let reply = plain.error(ResponseCode::ServFail);
        assert_eq!(reply.metadata.id, 11);
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert!(reply.metadata.recursion_available);
        assert_eq!(reply.queries, plain.queries);
        assert!(reply.edns.is_none());

        let edns = parse(&with_edns(query(12, "example.com."), 4096, true));
        let reply = edns.error(ResponseCode::ServFail);
        assert!(reply.edns.as_ref().unwrap().flags().dnssec_ok);
    }

    #[test]
    fn udp_replies_are_truncated_to_the_client_payload() {
        let client = parse(&query(1, "example.com."));
        let upstream = client.upstream_message(ecs("183.248.6.0/24"));
        let reply = client.reply(response_to(&upstream, 200)).unwrap();

        let udp = client.wire(&reply, true).unwrap();
        assert!(udp.len() <= 512);
        let decoded = Message::from_vec(&udp).unwrap();
        assert!(decoded.metadata.truncation);
        assert!(decoded.answers.len() < 200);
        assert_eq!(decoded.metadata.id, 1);

        let tcp = client.wire(&reply, false).unwrap();
        let decoded = Message::from_vec(&tcp).unwrap();
        assert!(!decoded.metadata.truncation);
        assert_eq!(decoded.answers.len(), 200);
    }

    #[test]
    fn udp_replies_honour_edns_but_never_exceed_the_server_payload() {
        let small = parse(&with_edns(query(1, "example.com."), 700, false));
        let large = parse(&with_edns(query(1, "example.com."), 4096, false));
        let upstream = small.upstream_message(ecs("183.248.6.0/24"));

        let reply = small.reply(response_to(&upstream, 200)).unwrap();
        let udp = small.wire(&reply, true).unwrap();
        assert!(udp.len() <= 700 && udp.len() > 512);
        assert!(Message::from_vec(&udp).unwrap().metadata.truncation);

        let reply = large.reply(response_to(&upstream, 200)).unwrap();
        let udp = large.wire(&reply, true).unwrap();
        assert!(udp.len() <= usize::from(SERVER_PAYLOAD) && udp.len() > 1000);
        let decoded = Message::from_vec(&udp).unwrap();
        assert!(decoded.metadata.truncation);
        assert!(decoded.edns.is_some());
    }

    #[test]
    fn small_udp_replies_are_not_truncated() {
        let client = parse(&query(1, "example.com."));
        let upstream = client.upstream_message(ecs("183.248.6.0/24"));
        let reply = client.reply(response_to(&upstream, 3)).unwrap();
        let decoded = Message::from_vec(&client.wire(&reply, true).unwrap()).unwrap();
        assert!(!decoded.metadata.truncation);
        assert_eq!(decoded.answers.len(), 3);
    }
}
