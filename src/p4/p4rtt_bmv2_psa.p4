#include <core.p4>
#include <psa.p4>

#define TCP_PAYLOAD_SIZE_TAB_FULL 16384

#define NULL 0

#define FLOW_TABLE_SIGN_WSZ 32
#define PACKET_TABLE_SIGN_WSZ 32

#define FLOW_TABLE_STAGE_SIZE 65536
#define PACKET_TABLE_STAGE_SIZE 65536
#define FLOW_TABLE_ADDR_WSZ 16
#define PACKET_TABLE_ADDR_WSZ 16

#define REPORT_RTT_PORT 4

typedef bit<FLOW_TABLE_ADDR_WSZ>   ft_addr_wsz;
typedef bit<PACKET_TABLE_ADDR_WSZ> pt_addr_wsz;

typedef bit<48> mac_addr_t;
typedef bit<32> ipv4_addr_t;

typedef bit<16> ether_type_t;
const ether_type_t ETHERTYPE_IPV4 = 16w0x0800;
const ether_type_t ETHERTYPE_PRTT = 16w0x9000;

typedef bit<8> ip_protocol_t;
const ip_protocol_t IP_PROTOCOL_TCP = 6;
const ip_protocol_t IP_PROTOCOL_UDP = 17;

typedef bit<8>  p4rtt_state_t;
typedef bit<32> tcp_seq_edge_t;
typedef bit<32> expected_ack_t;
typedef bit<32> timestamp_t;
typedef bit<32> flow_signature_t;
typedef bit<8>  recirculation_count_t;

const recirculation_count_t FLOW_TABLE_MAX_RECIRC   = 3;
const recirculation_count_t PACKET_TABLE_MAX_RECIRC = 3;

const p4rtt_state_t STATE_TCP_PACKET_IN                 = 1;
const p4rtt_state_t STATE_TCP_SEQ_COPY_IN               = 2;
const p4rtt_state_t STATE_FLOW_TABLE_INSERT_IN          = 3;
const p4rtt_state_t STATE_FLOW_TABLE_EVICTED_IN         = 4;
const p4rtt_state_t STATE_FLOW_EVICTED_PACKET_PENDING   = 5;
const p4rtt_state_t STATE_PACKET_TABLE_EVICTED_IN       = 6;

const p4rtt_state_t MATCH_TCP_SEQ_DIRECTION = 16;
const p4rtt_state_t MATCH_TCP_ACK_DIRECTION = 17;

const p4rtt_state_t STATE_TCP_BOTH_DIRECTIONS = 32;
const p4rtt_state_t STATE_TCP_SEQ_DIRECTION   = 33;
const p4rtt_state_t STATE_TCP_ACK_DIRECTION   = 34;

const bit<4> seed_stage_0 = 7;

const bit<4> seed_flow_signature   = 5;

const p4rtt_state_t MR_STATUS_NONE            = 1;
const p4rtt_state_t MR_STATUS_CONTINUE        = 2;
const p4rtt_state_t MR_STATUS_RANGE_COLLAPSED = 3;

typedef bit<8> work_role_t;
const work_role_t WORK_NONE     = 0;
const work_role_t WORK_MAKE_FTI = 1;
const work_role_t WORK_MAKE_RTT_REPORT = 2;

const MulticastGroup_t MC_H1_PLUS_REPORT = (MulticastGroup_t)104;
const MulticastGroup_t MC_H2_PLUS_REPORT = (MulticastGroup_t)105;
const MulticastGroup_t MC_H3_PLUS_REPORT = (MulticastGroup_t)106;

header ethernet_h {
    mac_addr_t dst_addr;
    mac_addr_t src_addr;
    bit<16> ether_type;
}

header ipv4_h {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> total_len;
    bit<16> identification;
    bit<3>  flags;
    bit<13> frag_offset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdr_checksum;
    ipv4_addr_t src_addr;
    ipv4_addr_t dst_addr;
}

header tcp_h {
    bit<16> src_port;
    bit<16> dst_port;
    bit<32> seq_no;
    bit<32> ack_no;
    bit<4>  data_offset;
    bit<6>  res;
    bit<1>  urg;
    bit<1>  ack;
    bit<1>  psh;
    bit<1>  rst;
    bit<1>  syn;
    bit<1>  fin;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgent_ptr;
}

struct flow_record_keyval_t {
    flow_signature_t flow_sign;
    tcp_seq_edge_t   right_edge;
    tcp_seq_edge_t   left_edge;
}

struct packet_record_keyval_t {
    expected_ack_t eack;
    timestamp_t   timestamp;
}

struct flow_record_key_t {
    flow_signature_t flow_sign;
}

struct packet_record_key_t {
    expected_ack_t eack;
}

struct flow_record_val_t {
    tcp_seq_edge_t right_edge;
    tcp_seq_edge_t left_edge;
}

header p4rtt_recirc_h {
    p4rtt_state_t         recirc_type;
    p4rtt_state_t         first_packet_type;
    flow_signature_t      first_flow_sign;
    expected_ack_t        first_packet_eack;
    flow_signature_t      curr_flow_sign;
    tcp_seq_edge_t        curr_flow_right_edge;
    tcp_seq_edge_t        curr_flow_left_edge;
    expected_ack_t        curr_packet_eack;
    timestamp_t           curr_packet_timestamp;
    recirculation_count_t recirc_count_flow;
    recirculation_count_t recirc_count_packet;
}

header bridged_md_h {
    bit<32> ingress_tstamp;
    p4rtt_state_t packet_type;
    p4rtt_state_t packet_status;
    p4rtt_state_t ft_update_status;
    flow_signature_t bridged_flow_sign;
    tcp_seq_edge_t bridged_right_edge;
    tcp_seq_edge_t bridged_left_edge;
    bit<32> sub_result_flow_signatures;
    work_role_t work_role;
}

header rtt_report_h {
    bit<16> src_port;
    bit<16> dst_port;
    bit<16> total_length;
    bit<16> checksum;
    expected_ack_t ack_no;
    timestamp_t pt_tstamp;
    timestamp_t rtt;
}

struct header_t {
    bridged_md_h bridged_md;
    ethernet_h ethernet;
    p4rtt_recirc_h p4rtt_recirc;
    ipv4_h ipv4;
    tcp_h tcp;
    rtt_report_h rtt_report;
}

struct empty_metadata_t { }

struct recirc_metadata_t {
}

struct metadata_t {
    bool parser_rejected;

    bit<32> ingress_tstamp;

    p4rtt_state_t seq_match_packet_type;
    bit<32> payload_size;

    p4rtt_state_t packet_type;
    p4rtt_state_t ft_update_status;
    p4rtt_state_t packet_status;

    flow_record_keyval_t curr_flow_rec;
    flow_record_val_t    read_flow_rec;

    tcp_seq_edge_t comp_left_edge;

    bool do_flow_signatures_match;
    bool do_packet_signatures_match;
    bool do_packet_eacks_match;

    bool recirculate_flow_record;
    bool recirculate_packet_record;
    bool p4rtt_recirc_valid;
    bool drop_packet;

    ft_addr_wsz ft_stage_0_index;
    pt_addr_wsz pt_stage_0_index;

    bit<16> counter_seq_pkts;
    bit<16> counter_recirc_pkts;
    bit<8>  counter_ack_pkts;

    packet_record_keyval_t curr_packet_rec;

    bit<32> sub_result_mr_comparison_crcl;
    bit<32> sub_result_mr_comparison_crrr;
    bit<32> sub_result_mr_comparison_clrr;
    bit<32> sub_result_mr_comparison_crrl;
    bit<32> sub_result_flow_signatures;
    bit<32> sub_result_packet_signatures;
    bit<32> sub_result_packet_eacks;
    bit<32> sub_result_eack_comparison_right;
    bit<32> sub_result_eack_comparison_left;
    bit<32> sampled_rtt;
    work_role_t work_role;
    PortId_t normal_egress_port;
}

parser CommonParser(
        packet_in pkt,
        out header_t hdr,
        inout metadata_t meta) {
    state start {
        hdr.p4rtt_recirc.setInvalid();
        hdr.rtt_report.setInvalid();
        transition parse_ethernet;
    }

    state parse_ethernet {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) {
            ETHERTYPE_IPV4: parse_ipv4;
            ETHERTYPE_PRTT: parse_p4rtt_recirc;
            default: parse_reject;
        }
    }

    state parse_p4rtt_recirc {
        pkt.extract(hdr.p4rtt_recirc);
        transition accept;
    }

    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            IP_PROTOCOL_TCP: parse_tcp;
            IP_PROTOCOL_UDP: parse_rtt;
            default: parse_reject;
        }
    }

    state parse_tcp {
        pkt.extract(hdr.tcp);
        transition accept;
    }

    state parse_rtt {
        pkt.extract(hdr.rtt_report);
        transition accept;
    }

    state parse_reject {
        meta.parser_rejected = true;
        transition accept;
    }
}

parser IngressParserImpl(
        packet_in pkt,
        out header_t hdr,
        inout metadata_t meta,
        in psa_ingress_parser_input_metadata_t istd,
        in empty_metadata_t resub_meta,
        in recirc_metadata_t recirc_meta) {
    CommonParser() common_parser;

    // After TM, egress extracts bridged_md then setInvalid; egress deparse emits 0 B for
    // invalid bridged_md. Packets to recirc therefore start at Ethernet, same as veth in.
    state start {
        meta.parser_rejected = false;
        meta.ingress_tstamp = 0;
        meta.seq_match_packet_type = NULL;
        meta.payload_size = NULL;
        meta.packet_type = NULL;
        meta.ft_update_status = MR_STATUS_NONE;
        meta.packet_status = NULL;
        meta.curr_flow_rec.flow_sign = NULL;
        meta.curr_flow_rec.right_edge = NULL;
        meta.curr_flow_rec.left_edge = NULL;
        meta.read_flow_rec.right_edge = NULL;
        meta.read_flow_rec.left_edge = NULL;
        meta.comp_left_edge = NULL;
        meta.do_flow_signatures_match = false;
        meta.do_packet_signatures_match = false;
        meta.do_packet_eacks_match = false;
        meta.recirculate_flow_record = false;
        meta.recirculate_packet_record = false;
        meta.p4rtt_recirc_valid = false;
        meta.drop_packet = true;
        meta.ft_stage_0_index = NULL;
        meta.pt_stage_0_index = NULL;
        meta.counter_seq_pkts = 0;
        meta.counter_recirc_pkts = 0;
        meta.counter_ack_pkts = 0;
        meta.curr_packet_rec.eack = NULL;
        meta.curr_packet_rec.timestamp = NULL;
        meta.sub_result_mr_comparison_crcl = 1;
        meta.sub_result_mr_comparison_crrr = 1;
        meta.sub_result_mr_comparison_clrr = 1;
        meta.sub_result_mr_comparison_crrl = 1;
        meta.sub_result_flow_signatures = 1;
        meta.sub_result_packet_signatures = 1;
        meta.sub_result_packet_eacks = 1;
        meta.sub_result_eack_comparison_right = 1;
        meta.sub_result_eack_comparison_left = 1;
        meta.sampled_rtt = 1;
        meta.work_role = WORK_NONE;

        transition parse_packet;
    }

    state parse_packet {
        hdr.bridged_md.setInvalid();
        common_parser.apply(pkt, hdr, meta);
        transition accept;
    }
}

control IngressControlImpl(
        inout header_t hdr,
        inout metadata_t meta,
        in psa_ingress_input_metadata_t istd,
        inout psa_ingress_output_metadata_t ostd) {
    action no_action() { }
    action set_packet_type(p4rtt_state_t pkt_type) { meta.packet_type = pkt_type; }
    action set_seq_match_packet_type(p4rtt_state_t pkt_type) {
        meta.seq_match_packet_type = pkt_type;
    }
    action set_seq_match_seq_direction() {
        meta.seq_match_packet_type = MATCH_TCP_SEQ_DIRECTION;
    }
    action set_seq_match_ack_direction() {
        meta.seq_match_packet_type = MATCH_TCP_ACK_DIRECTION;
    }
    table tab_determine_traffic_direction_priority_seq {
        const size = 256;
        key = {
            hdr.ipv4.src_addr: ternary;
            hdr.ipv4.dst_addr: ternary;
            hdr.tcp.src_port:  ternary;
            hdr.tcp.dst_port:  ternary;
        }
        actions = {
            set_seq_match_seq_direction;
            set_seq_match_ack_direction;
            set_seq_match_packet_type;
            no_action;
        }
        const entries = {
            #include "entries_interception_bgp.p4inc"
        }
        const default_action = no_action();
    }

    action act_compute_tcp_payload_size() {
        meta.payload_size = (bit<32>)hdr.ipv4.total_len -
            (((bit<32>)hdr.ipv4.ihl) << 2) -
            (((bit<32>)hdr.tcp.data_offset) << 2);
    }

    action act_determine_valid_packet_type() {
        if (hdr.tcp.fin == 1w0 && hdr.tcp.syn == 1w0 && hdr.tcp.rst == 1w0) {
            if (meta.packet_type == STATE_TCP_PACKET_IN &&
                    meta.seq_match_packet_type == MATCH_TCP_SEQ_DIRECTION &&
                    meta.payload_size != 32w0) {
                meta.packet_type = STATE_TCP_SEQ_DIRECTION;
            } else if (meta.packet_type == STATE_TCP_PACKET_IN &&
                    meta.seq_match_packet_type == MATCH_TCP_ACK_DIRECTION &&
                    hdr.tcp.ack == 1w1) {
                meta.packet_type = STATE_TCP_ACK_DIRECTION;
            } else if (meta.packet_type == STATE_TCP_SEQ_COPY_IN &&
                    meta.seq_match_packet_type == NULL &&
                    hdr.tcp.ack == 1w1) {
                meta.packet_type = STATE_TCP_SEQ_DIRECTION;
            }
        }
    }

    action act_extract_recirc_flow_header_into_curr_records() {
        meta.curr_flow_rec.flow_sign  = hdr.p4rtt_recirc.curr_flow_sign;
        meta.curr_flow_rec.right_edge = hdr.p4rtt_recirc.curr_flow_right_edge;
        meta.curr_flow_rec.left_edge  = hdr.p4rtt_recirc.curr_flow_left_edge;
        meta.comp_left_edge = meta.curr_flow_rec.left_edge;
    }

    action act_extract_recirc_packet_header_into_curr_records() {
        meta.curr_flow_rec.flow_sign = hdr.p4rtt_recirc.curr_flow_sign;
    }

    action subtract_for_comparison_curr_edges() {
        meta.sub_result_mr_comparison_crcl =
            meta.curr_flow_rec.right_edge - meta.curr_flow_rec.left_edge;
    }

    action subtract_for_comparison_right_edges() {
        meta.sub_result_mr_comparison_crrr =
            meta.curr_flow_rec.right_edge - meta.read_flow_rec.right_edge;
    }

    action subtract_for_comparison_curr_left_edge_with_mem_right_edge() {
        meta.sub_result_mr_comparison_clrr =
            meta.curr_flow_rec.left_edge - meta.read_flow_rec.right_edge;
    }

    action subtract_for_comparison_curr_right_edge_with_mem_left_edge() {
        meta.sub_result_mr_comparison_crrl =
            meta.curr_flow_rec.right_edge - meta.read_flow_rec.left_edge;
    }

    action subtract_for_comparison_flow_table_cycle() {
        meta.sub_result_flow_signatures =
            meta.curr_flow_rec.flow_sign - hdr.p4rtt_recirc.first_flow_sign;
    }

    Hash<flow_signature_t>(PSA_HashAlgorithm_t.CRC32) hash_seq_flow_sign;
    Hash<flow_signature_t>(PSA_HashAlgorithm_t.CRC32) hash_ack_flow_sign;

    action act_compute_seq_flow_signature() {
        meta.curr_flow_rec.flow_sign = hash_seq_flow_sign.get_hash({
            seed_flow_signature,
            hdr.ipv4.src_addr,
            hdr.ipv4.dst_addr,
            hdr.tcp.src_port,
            hdr.tcp.dst_port
        });
    }

    action act_compute_ack_flow_signature() {
        meta.curr_flow_rec.flow_sign = hash_ack_flow_sign.get_hash({
            seed_flow_signature,
            hdr.ipv4.dst_addr,
            hdr.ipv4.src_addr,
            hdr.tcp.dst_port,
            hdr.tcp.src_port
        });
    }

    action act_compute_seq_flow_mr_edges() {
        meta.curr_flow_rec.right_edge = hdr.tcp.seq_no + meta.payload_size;
        meta.curr_flow_rec.left_edge  = hdr.tcp.seq_no;
    }

    action act_compute_ack_flow_mr_edges() {
        meta.curr_flow_rec.right_edge = hdr.tcp.ack_no;
        meta.curr_flow_rec.left_edge  = hdr.tcp.ack_no;
    }

    Hash<ft_addr_wsz>(PSA_HashAlgorithm_t.CRC16) flow_table_stage_0_hash;

    action act_compute_index_flow_table_stage_0() {
        meta.ft_stage_0_index = flow_table_stage_0_hash.get_hash({
            seed_stage_0,
            meta.curr_flow_rec.flow_sign
        });
    }

    Register<flow_signature_t, ft_addr_wsz>(FLOW_TABLE_STAGE_SIZE)
        flow_table_stage_0_flow_signature;
    Register<tcp_seq_edge_t, ft_addr_wsz>(FLOW_TABLE_STAGE_SIZE)
        flow_table_stage_0_mr_right_edge;
    Register<tcp_seq_edge_t, ft_addr_wsz>(FLOW_TABLE_STAGE_SIZE)
        flow_table_stage_0_mr_left_edge;

    action act_get_match_flow_table_stage_0_flow_signature() {
        flow_signature_t mem_cell;
        mem_cell = flow_table_stage_0_flow_signature.read(meta.ft_stage_0_index);
        meta.do_flow_signatures_match = false;
        if (mem_cell == meta.curr_flow_rec.flow_sign) {
            meta.do_flow_signatures_match = true;
        }
    }

    action act_set_flow_table_stage_0_flow_signature() {
        flow_signature_t mem_cell;
        mem_cell = flow_table_stage_0_flow_signature.read(meta.ft_stage_0_index);
        flow_table_stage_0_flow_signature.write(
            meta.ft_stage_0_index,
            meta.curr_flow_rec.flow_sign);
        meta.curr_flow_rec.flow_sign = mem_cell;
    }

    action act_set_flow_table_stage_0_flow_signature_direct() {
        flow_table_stage_0_flow_signature.write(
            meta.ft_stage_0_index,
            meta.curr_flow_rec.flow_sign);
    }

    action act_get_flow_table_stage_0_mrr() {
        meta.curr_flow_rec.right_edge =
            flow_table_stage_0_mr_right_edge.read(meta.ft_stage_0_index);
    }

    action act_get_flow_table_stage_0_mrr_ack() {
        meta.read_flow_rec.right_edge =
            flow_table_stage_0_mr_right_edge.read(meta.ft_stage_0_index);
    }

    action act_set_flow_table_stage_0_mrr() {
        tcp_seq_edge_t mem_cell;
        mem_cell = flow_table_stage_0_mr_right_edge.read(meta.ft_stage_0_index);
        flow_table_stage_0_mr_right_edge.write(
            meta.ft_stage_0_index,
            meta.curr_flow_rec.right_edge);
        meta.curr_flow_rec.right_edge = mem_cell;
    }

    action act_set_flow_table_stage_0_mrr_direct() {
        flow_table_stage_0_mr_right_edge.write(
            meta.ft_stage_0_index,
            meta.curr_flow_rec.right_edge);
    }

    action act_update_flow_table_stage_0_seq_mrr_setmax() {
        tcp_seq_edge_t mem_cell;
        tcp_seq_edge_t new_cell;
        mem_cell = flow_table_stage_0_mr_right_edge.read(meta.ft_stage_0_index);
        new_cell = mem_cell;
        if (mem_cell < meta.curr_flow_rec.right_edge) {
            new_cell = meta.curr_flow_rec.right_edge;
        }
        flow_table_stage_0_mr_right_edge.write(meta.ft_stage_0_index, new_cell);
        meta.read_flow_rec.right_edge = mem_cell;
    }

    action act_get_flow_table_stage_0_mrl() {
        meta.curr_flow_rec.left_edge =
            flow_table_stage_0_mr_left_edge.read(meta.ft_stage_0_index);
    }

    action act_set_flow_table_stage_0_mrl() {
        tcp_seq_edge_t mem_cell;
        mem_cell = flow_table_stage_0_mr_left_edge.read(meta.ft_stage_0_index);
        flow_table_stage_0_mr_left_edge.write(meta.ft_stage_0_index, meta.comp_left_edge);
        meta.curr_flow_rec.left_edge = mem_cell;
    }

    action act_set_flow_table_stage_0_mrl_direct() {
        flow_table_stage_0_mr_left_edge.write(
            meta.ft_stage_0_index,
            meta.curr_flow_rec.left_edge);
    }

    action act_update_ft_stage_0_mrl_setnull() {
        meta.comp_left_edge = NULL;
        act_set_flow_table_stage_0_mrl();
    }

    action act_update_flow_table_stage_0_seq_mrl_setinifnull() {
        tcp_seq_edge_t mem_cell;
        tcp_seq_edge_t new_cell;
        mem_cell = flow_table_stage_0_mr_left_edge.read(meta.ft_stage_0_index);
        new_cell = mem_cell;
        if (mem_cell == NULL) {
            new_cell = meta.comp_left_edge;
        }
        flow_table_stage_0_mr_left_edge.write(meta.ft_stage_0_index, new_cell);
    }

    action act_update_flow_table_stage_0_ack_mrl_setnewifmaxornullifequal() {
        tcp_seq_edge_t mem_cell;
        tcp_seq_edge_t new_cell;
        mem_cell = flow_table_stage_0_mr_left_edge.read(meta.ft_stage_0_index);
        new_cell = mem_cell;
        if (meta.curr_flow_rec.right_edge > mem_cell) {
            new_cell = meta.curr_flow_rec.right_edge;
        } else if (meta.curr_flow_rec.right_edge == mem_cell) {
            new_cell = NULL;
        }
        flow_table_stage_0_mr_left_edge.write(meta.ft_stage_0_index, new_cell);
        meta.read_flow_rec.left_edge = mem_cell;
    }

    // BMv2 PSA: must setValid() before field writes; setValid() last zeroes the header.
    action act_populate_bridged_metadata() {
        hdr.bridged_md.setValid();
        hdr.bridged_md.ingress_tstamp = meta.ingress_tstamp;
        hdr.bridged_md.packet_type = meta.packet_type;
        hdr.bridged_md.packet_status = meta.packet_status;
        hdr.bridged_md.ft_update_status = meta.ft_update_status;
        hdr.bridged_md.bridged_flow_sign = meta.curr_flow_rec.flow_sign;
        hdr.bridged_md.bridged_right_edge = meta.curr_flow_rec.right_edge;
        hdr.bridged_md.bridged_left_edge = meta.curr_flow_rec.left_edge;
        hdr.bridged_md.sub_result_flow_signatures = meta.sub_result_flow_signatures;
        hdr.bridged_md.work_role = meta.work_role;
    }

    // Mininet host-port forwarding for regular IPv4/TCP traffic.
    action act_set_normal_port_h1() { meta.normal_egress_port = (PortId_t)1; }
    action act_set_normal_port_h2() { meta.normal_egress_port = (PortId_t)2; }
    action act_set_normal_port_h3() { meta.normal_egress_port = (PortId_t)3; }
    action act_set_normal_port_cap() { meta.normal_egress_port = (PortId_t)4; }

    table tab_forward_ipv4_hosts {
        const size = 4;
        key = {
            hdr.ipv4.dst_addr: exact;
        }
        actions = {
            act_set_normal_port_h1;
            act_set_normal_port_h2;
            act_set_normal_port_h3;
            act_set_normal_port_cap;
            no_action;
        }
        const default_action = no_action();
        const entries = {
            ( 32w0x0b000101 ) : act_set_normal_port_h1();
            ( 32w0x0b000102 ) : act_set_normal_port_h2();
            ( 32w0x0d000101 ) : act_set_normal_port_h3();
            ( 32w0x0b000104 ) : act_set_normal_port_cap();
        }
    }

    apply {
        meta.work_role = WORK_NONE;
        meta.normal_egress_port = (PortId_t)0;
        if (meta.parser_rejected) {
            act_populate_bridged_metadata();
            ingress_drop(ostd);
            return;
        }

        // Use real PSA ingress timestamp (lower 32 bits) for RTT math.
        meta.ingress_tstamp = (bit<32>)(TimestampUint_t)istd.ingress_timestamp;

        if (hdr.ethernet.isValid() &&
                hdr.p4rtt_recirc.isValid() &&
                !hdr.ipv4.isValid() &&
                !hdr.tcp.isValid()) {
            set_packet_type(hdr.p4rtt_recirc.recirc_type);

            if (meta.packet_type == STATE_FLOW_TABLE_INSERT_IN ||
                    meta.packet_type == STATE_FLOW_TABLE_EVICTED_IN ||
                    meta.packet_type == STATE_FLOW_EVICTED_PACKET_PENDING) {
                act_extract_recirc_flow_header_into_curr_records();
                meta.packet_status = 50;
            } else if (meta.packet_type == STATE_PACKET_TABLE_EVICTED_IN) {
                act_extract_recirc_packet_header_into_curr_records();
                meta.packet_status = 60;
            }
        } else if (hdr.ethernet.isValid() &&
                !hdr.p4rtt_recirc.isValid() &&
                hdr.ipv4.isValid() &&
                hdr.tcp.isValid()) {
            if (istd.packet_path == PSA_PacketPath_t.RECIRCULATE) {
                meta.packet_type = STATE_TCP_SEQ_COPY_IN;
            } else {
                meta.packet_type = STATE_TCP_PACKET_IN;
                tab_determine_traffic_direction_priority_seq.apply();
            }

            act_compute_tcp_payload_size();
            act_determine_valid_packet_type();

            if (meta.packet_type == STATE_TCP_SEQ_DIRECTION) {
                act_compute_seq_flow_signature();
                act_compute_seq_flow_mr_edges();
                subtract_for_comparison_curr_edges();
                meta.packet_status = 70;
            } else if (meta.packet_type == STATE_TCP_ACK_DIRECTION ||
                    meta.packet_type == STATE_TCP_BOTH_DIRECTIONS) {
                act_compute_ack_flow_signature();
                act_compute_ack_flow_mr_edges();
                meta.packet_status = 80;
            }
        }

        act_compute_index_flow_table_stage_0();
        if (meta.packet_status == 50) {
            act_set_flow_table_stage_0_flow_signature();
        } else if (meta.packet_status == 60 ||
                meta.packet_status == 70 ||
                meta.packet_status == 80) {
            act_get_match_flow_table_stage_0_flow_signature();
        }

        if ((meta.packet_status == 70 || meta.packet_status == 80) &&
                meta.do_flow_signatures_match) {
        } else if ((meta.packet_status == 70 || meta.packet_status == 80) &&
                !meta.do_flow_signatures_match) {
        }

        if (meta.packet_status == 50 &&
                (meta.packet_type == STATE_FLOW_TABLE_EVICTED_IN ||
                 meta.packet_type == STATE_FLOW_EVICTED_PACKET_PENDING)) {
            subtract_for_comparison_flow_table_cycle();
        } else if (meta.packet_status == 60 && meta.do_flow_signatures_match) {
            meta.packet_status = 61;
        } else if (meta.packet_status == 70 && meta.do_flow_signatures_match) {
            if (meta.sub_result_mr_comparison_crcl[31:31] == 1) {
                if (meta.curr_flow_rec.right_edge == NULL) {
                    meta.curr_flow_rec.right_edge = 1;
                }
                meta.packet_status = 71;
            } else {
                meta.packet_status = 72;
            }
        } else if (meta.packet_status == 70 && !meta.do_flow_signatures_match) {
            // BMv2 fallback: direct FT insert on fresh SEQ miss.
            // PRE multicast cannot target PSA recirculate special port.
            act_set_flow_table_stage_0_flow_signature_direct();
            act_set_flow_table_stage_0_mrr_direct();
            act_set_flow_table_stage_0_mrl_direct();
            meta.packet_type = STATE_TCP_SEQ_DIRECTION;
            meta.ft_update_status = MR_STATUS_NONE;
            meta.work_role = WORK_NONE;
        } else if (meta.packet_status == 80 && meta.do_flow_signatures_match) {
            meta.packet_status = 81;
        }

        if (meta.packet_status == 50 || meta.packet_status == 71) {
            act_set_flow_table_stage_0_mrr();
        } else if (meta.packet_status == 61) {
            act_get_flow_table_stage_0_mrr();
        } else if (meta.packet_status == 72) {
            act_update_flow_table_stage_0_seq_mrr_setmax();
        } else if (meta.packet_status == 81) {
            act_get_flow_table_stage_0_mrr_ack();
        }

        if (meta.packet_status == 71) {
            meta.comp_left_edge = 1;
            meta.packet_status = 73;
        } else if (meta.packet_status == 72) {
            subtract_for_comparison_right_edges();
            subtract_for_comparison_curr_left_edge_with_mem_right_edge();

            if (meta.sub_result_mr_comparison_crrr[31:31] == 1) {
                meta.packet_status = 74;
                meta.ft_update_status = MR_STATUS_RANGE_COLLAPSED;
            } else if (meta.sub_result_mr_comparison_clrr == 0) {
                meta.comp_left_edge = meta.curr_flow_rec.left_edge;
                meta.packet_status = 75;
                meta.ft_update_status = MR_STATUS_CONTINUE;
            } else if (meta.sub_result_mr_comparison_clrr[31:31] == 1) {
                meta.packet_status = 76;
                meta.ft_update_status = MR_STATUS_RANGE_COLLAPSED;
            } else {
                meta.comp_left_edge = meta.curr_flow_rec.left_edge;
                meta.packet_status = 77;
                meta.ft_update_status = MR_STATUS_CONTINUE;
            }
        } else if (meta.packet_status == 81) {
            subtract_for_comparison_right_edges();
            if (meta.sub_result_mr_comparison_crrr == 0) {
                meta.packet_status = 83;
            } else if (meta.sub_result_mr_comparison_crrr[31:31] == 1) {
                meta.packet_status = 84;
            }
        }

        if (meta.packet_status == 50 ||
                meta.packet_status == 73 ||
                meta.packet_status == 77) {
            act_set_flow_table_stage_0_mrl();
        } else if (meta.packet_status == 61) {
            act_get_flow_table_stage_0_mrl();
        } else if (meta.packet_status == 74 ||
                meta.packet_status == 76 ||
                meta.packet_status == 83) {
            act_update_ft_stage_0_mrl_setnull();
        } else if (meta.packet_status == 75) {
            act_update_flow_table_stage_0_seq_mrl_setinifnull();
        } else if (meta.packet_status == 84) {
            act_update_flow_table_stage_0_ack_mrl_setnewifmaxornullifequal();
        }

        subtract_for_comparison_curr_right_edge_with_mem_left_edge();

        if (meta.packet_status == 83) {
            if (meta.curr_flow_rec.left_edge > NULL) {
                meta.ft_update_status = MR_STATUS_CONTINUE;
            } else {
                meta.ft_update_status = MR_STATUS_RANGE_COLLAPSED;
            }
        } else if (meta.packet_status == 84 && meta.read_flow_rec.left_edge > NULL) {
            if (meta.sub_result_mr_comparison_crrl == 0) {
                meta.ft_update_status = MR_STATUS_RANGE_COLLAPSED;
            } else if (meta.sub_result_mr_comparison_crrl[31:31] == 0) {
                meta.ft_update_status = MR_STATUS_CONTINUE;
            }
        }

        if (istd.packet_path == PSA_PacketPath_t.NORMAL &&
                hdr.ipv4.isValid() &&
                hdr.tcp.isValid() &&
                !hdr.p4rtt_recirc.isValid() &&
                (meta.packet_type == STATE_TCP_ACK_DIRECTION ||
                 meta.packet_type == STATE_TCP_BOTH_DIRECTIONS) &&
                (meta.packet_status == 83 || meta.packet_status == 84)) {
            // Match original Tofino boundary: fork ACK status 83/84 candidates.
            // Egress report replica will decide whether ft_update_status allows emit.
            meta.work_role = WORK_MAKE_RTT_REPORT;
        }

        if (istd.packet_path == PSA_PacketPath_t.NORMAL &&
                hdr.ipv4.isValid() &&
                hdr.tcp.isValid() &&
                !hdr.p4rtt_recirc.isValid()) {
            // Default for regular TCP traffic: normal forwarding by destination host.
            tab_forward_ipv4_hosts.apply();
            if (meta.normal_egress_port == (PortId_t)0) {
                ostd.drop = true;
            } else if (meta.work_role == WORK_NONE) {
                send_to_port(ostd, meta.normal_egress_port);
            } else {
                // BMv2 quirk: avoid table keys on metadata just written in same pass.
                if (meta.work_role == WORK_MAKE_RTT_REPORT) {
                    if (meta.normal_egress_port == (PortId_t)1) {
                        multicast(ostd, MC_H1_PLUS_REPORT);
                    } else if (meta.normal_egress_port == (PortId_t)2) {
                        multicast(ostd, MC_H2_PLUS_REPORT);
                    } else if (meta.normal_egress_port == (PortId_t)3) {
                        multicast(ostd, MC_H3_PLUS_REPORT);
                    } else {
                        ostd.drop = true;
                    }
                } else {
                    ostd.drop = true;
                }
            }
        } else if (hdr.p4rtt_recirc.isValid() ||
                istd.packet_path == PSA_PacketPath_t.RECIRCULATE ||
                meta.packet_type == STATE_FLOW_TABLE_INSERT_IN ||
                meta.packet_type == STATE_FLOW_TABLE_EVICTED_IN ||
                meta.packet_type == STATE_FLOW_EVICTED_PACKET_PENDING ||
                meta.packet_type == STATE_PACKET_TABLE_EVICTED_IN) {
            // Recirculation is reserved for explicit recirc/lazy-eviction states only.
            send_to_port(ostd, PSA_PORT_RECIRCULATE);
        } else {
            // Non-TCP / unsupported paths: drop by default.
            ostd.drop = true;
        }

        act_populate_bridged_metadata();
    }
}

control IngressDeparserImpl(
        packet_out pkt,
        out empty_metadata_t clone_i2e_meta,
        out empty_metadata_t resub_meta,
        out empty_metadata_t normal_meta,
        inout header_t hdr,
        in metadata_t meta,
        in psa_ingress_output_metadata_t istd) {
    apply {
        pkt.emit(hdr.bridged_md);
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.ipv4);
        pkt.emit(hdr.p4rtt_recirc);
        pkt.emit(hdr.tcp);
        pkt.emit(hdr.rtt_report);
    }
}

parser EgressParserImpl(
        packet_in pkt,
        out header_t hdr,
        inout metadata_t meta,
        in psa_egress_parser_input_metadata_t istd,
        in empty_metadata_t normal_meta,
        in empty_metadata_t clone_i2e_meta,
        in empty_metadata_t clone_e2e_meta) {
    state start {
        meta.work_role = WORK_NONE;
        pkt.extract(hdr.bridged_md);
        transition parse_ethernet;
    }

    state parse_ethernet {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) {
            ETHERTYPE_IPV4: parse_ipv4;
            ETHERTYPE_PRTT: parse_p4rtt_recirc;
            default: accept;
        }
    }

    state parse_p4rtt_recirc {
        pkt.extract(hdr.p4rtt_recirc);
        transition accept;
    }

    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            IP_PROTOCOL_TCP: parse_tcp;
            IP_PROTOCOL_UDP: parse_rtt;
            default: accept;
        }
    }

    state parse_tcp {
        pkt.extract(hdr.tcp);
        transition accept;
    }

    state parse_rtt {
        pkt.extract(hdr.rtt_report);
        transition accept;
    }
}

control EgressControlImpl(
        inout header_t hdr,
        inout metadata_t meta,
        in psa_egress_input_metadata_t istd,
        inout psa_egress_output_metadata_t ostd) {
    action no_action() { }

    action act_extract_bridged_metadata() {
        meta.ingress_tstamp = hdr.bridged_md.ingress_tstamp;
        meta.packet_type = hdr.bridged_md.packet_type;
        meta.packet_status = hdr.bridged_md.packet_status;
        meta.ft_update_status = hdr.bridged_md.ft_update_status;
        meta.curr_flow_rec.flow_sign = hdr.bridged_md.bridged_flow_sign;
        meta.curr_flow_rec.right_edge = hdr.bridged_md.bridged_right_edge;
        meta.curr_flow_rec.left_edge = hdr.bridged_md.bridged_left_edge;
        meta.sub_result_flow_signatures = hdr.bridged_md.sub_result_flow_signatures;
        meta.work_role = hdr.bridged_md.work_role;
        hdr.bridged_md.setInvalid();
    }

    action act_set_for_recirculation() {
        // PRTT-rewritten recirculation flavor: replace IPv4/TCP with p4rtt_recirc.
        // Ethernet is already valid from parse; only set ether_type (setValid can zero on BMv2).
        hdr.ethernet.ether_type = ETHERTYPE_PRTT;
        hdr.ipv4.setInvalid();
        hdr.tcp.setInvalid();
        hdr.p4rtt_recirc.setValid();
        meta.drop_packet = false;
    }

    action set_flow_recirculation_status(bit<1> flow_recirc) {
        if (flow_recirc == 1w1) {
            meta.recirculate_flow_record = true;
        } else {
            meta.recirculate_flow_record = false;
        }
    }

    action set_flow_recirculation_as_last() {
        meta.recirculate_flow_record = true;
        hdr.p4rtt_recirc.recirc_count_flow = FLOW_TABLE_MAX_RECIRC - 1;
    }

    table tab_determine_flow_recirculation_status {
        const size = 5;
        key = {
            meta.packet_status: exact;
            hdr.p4rtt_recirc.recirc_count_flow: ternary;
            meta.curr_flow_rec.flow_sign: ternary;
            meta.curr_flow_rec.left_edge: ternary;
            meta.sub_result_flow_signatures: ternary;
        }
        actions = {
            set_flow_recirculation_status;
            set_flow_recirculation_as_last;
            no_action;
        }
        const default_action = no_action();
        const entries = {
            ( 50, FLOW_TABLE_MAX_RECIRC, _, _, _ ) : set_flow_recirculation_status(1w0);
            ( 50, _, NULL, _, _ ) : set_flow_recirculation_status(1w0);
            ( 50, _, _, NULL, _ ) : set_flow_recirculation_status(1w0);
            ( 50, _, _, _, 0 ) : set_flow_recirculation_as_last();
            ( 50, _, _, _, _ ) : set_flow_recirculation_status(1w1);
        }
    }

    action act_assign_curr_fields_to_recirc_curr_flow_sign_header() {
        hdr.p4rtt_recirc.curr_flow_sign = meta.curr_flow_rec.flow_sign;
    }

    action act_assign_curr_fields_to_recirc_curr_flow_header() {
        act_assign_curr_fields_to_recirc_curr_flow_sign_header();
        hdr.p4rtt_recirc.curr_flow_right_edge = meta.curr_flow_rec.right_edge;
        hdr.p4rtt_recirc.curr_flow_left_edge = meta.curr_flow_rec.left_edge;
    }

    action act_assign_fresh_curr_fields_to_recirc_curr_packet_header() {
        hdr.p4rtt_recirc.curr_packet_eack = meta.curr_flow_rec.right_edge;
        hdr.p4rtt_recirc.curr_packet_timestamp = meta.ingress_tstamp;
    }

    action act_assign_curr_fields_to_recirc_curr_packet_header() {
        hdr.p4rtt_recirc.curr_packet_eack = meta.curr_packet_rec.eack;
        hdr.p4rtt_recirc.curr_packet_timestamp = meta.curr_packet_rec.timestamp;
    }

    action act_assign_curr_fields_to_recirc_curr_packet_only_header() {
        act_assign_curr_fields_to_recirc_curr_flow_sign_header();
        act_assign_curr_fields_to_recirc_curr_packet_header();
    }

    action act_set_initial_recirc_counts() {
        hdr.p4rtt_recirc.recirc_count_flow = 1;
        hdr.p4rtt_recirc.recirc_count_packet = 0;
    }

    action act_increment_flow_recirc_count() {
        hdr.p4rtt_recirc.recirc_count_flow = hdr.p4rtt_recirc.recirc_count_flow + 1;
    }

    action act_increment_packet_recirc_count() {
        hdr.p4rtt_recirc.recirc_count_packet = hdr.p4rtt_recirc.recirc_count_packet + 1;
    }

    action act_extract_recirc_packet_headers_only_into_curr_records() {
        meta.curr_packet_rec.eack = hdr.p4rtt_recirc.curr_packet_eack;
        meta.curr_packet_rec.timestamp = hdr.p4rtt_recirc.curr_packet_timestamp;
    }

    action act_extract_recirc_packet_header_into_curr_records_for_fti_pin() {
        meta.curr_flow_rec.flow_sign = hdr.p4rtt_recirc.curr_flow_sign;
        act_extract_recirc_packet_headers_only_into_curr_records();
    }

    action act_extract_recirc_packet_header_into_curr_records_for_fte_pre() {
        meta.curr_flow_rec.flow_sign = hdr.p4rtt_recirc.first_flow_sign;
        act_extract_recirc_packet_headers_only_into_curr_records();
    }

    action subtract_for_comparison_packet_table_cycle() {
        meta.sub_result_packet_signatures =
            meta.curr_flow_rec.flow_sign - hdr.p4rtt_recirc.first_flow_sign;
        meta.sub_result_packet_eacks =
            meta.curr_packet_rec.eack - hdr.p4rtt_recirc.first_packet_eack;
    }

    action subtract_for_comparison_staleness_right() {
        meta.sub_result_eack_comparison_right =
            meta.curr_flow_rec.right_edge - meta.curr_packet_rec.eack;
    }

    action subtract_for_comparison_staleness_left() {
        meta.sub_result_eack_comparison_left =
            meta.curr_packet_rec.eack - meta.curr_flow_rec.left_edge;
    }

    action act_assign_first_records_to_flow_recirc_header() {
        hdr.p4rtt_recirc.first_flow_sign = meta.curr_flow_rec.flow_sign;
    }

    action act_assign_first_records_to_packet_recirc_header() {
        hdr.p4rtt_recirc.first_packet_eack = meta.curr_flow_rec.right_edge;
    }

    action act_assign_first_records_to_recirc_headers() {
        act_assign_first_records_to_flow_recirc_header();
        act_assign_first_records_to_packet_recirc_header();
    }

    action set_packet_recirculation_status(bit<1> pkt_recirc) {
        if (pkt_recirc == 1w1) {
            meta.recirculate_packet_record = true;
        } else {
            meta.recirculate_packet_record = false;
        }
    }

    action set_packet_recirculation_as_last() {
        meta.recirculate_packet_record = true;
        hdr.p4rtt_recirc.recirc_count_packet = PACKET_TABLE_MAX_RECIRC - 1;
    }

    table tab_determine_packet_recirculation_status {
        const size = 8;
        key = {
            meta.packet_status: exact;
            hdr.p4rtt_recirc.recirc_count_packet: ternary;
            meta.curr_packet_rec.timestamp: ternary;
            meta.sub_result_packet_signatures: ternary;
            meta.sub_result_packet_eacks: ternary;
        }
        actions = {
            set_packet_recirculation_status;
            set_packet_recirculation_as_last;
            no_action;
        }
        const default_action = no_action();
        const entries = {
            ( 50, PACKET_TABLE_MAX_RECIRC, _, _, _ ) : set_packet_recirculation_status(1w0);
            ( 50, _, NULL, _, _ ) : set_packet_recirculation_status(1w0);
            ( 50, _, _, 0, 0 ) : set_packet_recirculation_as_last();
            ( 50, _, _, _, _ ) : set_packet_recirculation_status(1w1);
            ( 62, PACKET_TABLE_MAX_RECIRC, _, _, _ ) : set_packet_recirculation_status(1w0);
            ( 62, _, NULL, _, _ ) : set_packet_recirculation_status(1w0);
            ( 62, _, _, 0, 0 ) : set_packet_recirculation_as_last();
            ( 62, _, _, _, _ ) : set_packet_recirculation_status(1w1);
        }
    }

    action ack_set_curr_packet_record() {
        meta.curr_packet_rec.eack = meta.curr_flow_rec.right_edge;
        meta.curr_packet_rec.timestamp = meta.ingress_tstamp;
    }

    action act_set_outgoing_packet_type(p4rtt_state_t outgoing_pkt_type) {
        hdr.p4rtt_recirc.recirc_type = outgoing_pkt_type;
    }

    table tab_set_outgoing_packet_type {
        const size = 6;
        key = {
            meta.packet_status: exact;
            meta.packet_type: exact;
            meta.recirculate_flow_record: exact;
            meta.recirculate_packet_record: exact;
        }
        actions = { act_set_outgoing_packet_type; no_action; }
        const default_action = no_action();
        const entries = {
            ( 50, STATE_FLOW_TABLE_INSERT_IN, true, false ) :
                act_set_outgoing_packet_type(STATE_FLOW_EVICTED_PACKET_PENDING);
            ( 50, STATE_FLOW_TABLE_INSERT_IN, false, true ) :
                act_set_outgoing_packet_type(STATE_PACKET_TABLE_EVICTED_IN);
            ( 50, STATE_FLOW_TABLE_EVICTED_IN, true, false ) :
                act_set_outgoing_packet_type(STATE_FLOW_TABLE_EVICTED_IN);
            ( 50, STATE_FLOW_EVICTED_PACKET_PENDING, true, false ) :
                act_set_outgoing_packet_type(STATE_FLOW_EVICTED_PACKET_PENDING);
            ( 50, STATE_FLOW_EVICTED_PACKET_PENDING, false, true ) :
                act_set_outgoing_packet_type(STATE_PACKET_TABLE_EVICTED_IN);
            ( 62, STATE_PACKET_TABLE_EVICTED_IN, false, true ) :
                act_set_outgoing_packet_type(STATE_PACKET_TABLE_EVICTED_IN);
        }
    }

    Hash<pt_addr_wsz>(PSA_HashAlgorithm_t.CRC16) packet_table_stage_0_hash;

    action act_compute_index_packet_table_stage_0() {
        meta.pt_stage_0_index = packet_table_stage_0_hash.get_hash({
            seed_stage_0,
            meta.curr_flow_rec.flow_sign,
            meta.curr_packet_rec.eack
        });
    }

    Register<flow_signature_t, pt_addr_wsz>(PACKET_TABLE_STAGE_SIZE)
        packet_table_stage_0_packet_signature;
    Register<expected_ack_t, pt_addr_wsz>(PACKET_TABLE_STAGE_SIZE)
        packet_table_stage_0_eack;
    Register<timestamp_t, pt_addr_wsz>(PACKET_TABLE_STAGE_SIZE)
        packet_table_stage_0_timestamp;

    action act_get_match_packet_table_stage_0_packet_signature() {
        flow_signature_t mem_cell;
        mem_cell = packet_table_stage_0_packet_signature.read(meta.pt_stage_0_index);
        meta.do_packet_signatures_match = false;
        if (mem_cell == meta.curr_flow_rec.flow_sign) {
            meta.do_packet_signatures_match = true;
        }
    }

    action act_set_packet_table_stage_0_packet_signature() {
        flow_signature_t mem_cell;
        mem_cell = packet_table_stage_0_packet_signature.read(meta.pt_stage_0_index);
        packet_table_stage_0_packet_signature.write(
            meta.pt_stage_0_index,
            meta.curr_flow_rec.flow_sign);
        meta.curr_flow_rec.flow_sign = mem_cell;
    }

    action act_set_packet_table_stage_0_eack() {
        expected_ack_t mem_cell;
        mem_cell = packet_table_stage_0_eack.read(meta.pt_stage_0_index);
        packet_table_stage_0_eack.write(meta.pt_stage_0_index, meta.curr_packet_rec.eack);
        meta.curr_packet_rec.eack = mem_cell;
    }

    action act_get_match_packet_table_stage_0_eack() {
        expected_ack_t mem_cell;
        mem_cell = packet_table_stage_0_eack.read(meta.pt_stage_0_index);
        meta.do_packet_eacks_match = false;
        if (mem_cell == meta.curr_packet_rec.eack) {
            meta.do_packet_eacks_match = true;
        }
    }

    action act_set_packet_table_stage_0_timestamp() {
        timestamp_t mem_cell;
        mem_cell = packet_table_stage_0_timestamp.read(meta.pt_stage_0_index);
        packet_table_stage_0_timestamp.write(
            meta.pt_stage_0_index,
            meta.curr_packet_rec.timestamp);
        meta.curr_packet_rec.timestamp = mem_cell;
    }

    action act_delete_packet_table_stage_0_timestamp_sample_rtt() {
        timestamp_t mem_cell;
        mem_cell = packet_table_stage_0_timestamp.read(meta.pt_stage_0_index);
        packet_table_stage_0_timestamp.write(meta.pt_stage_0_index, NULL);
        meta.curr_packet_rec.timestamp = mem_cell;
    }

    Register<bit<16>, bit<1>>(1) counter_seq_packets;
    Register<bit<16>, bit<1>>(1) counter_recirc_packets;
    Register<bit<8>, bit<1>>(1) counter_ack_packets;

    action act_counter_seq_packets_increment() {
        bit<16> mem_cell;
        mem_cell = counter_seq_packets.read(0);
        counter_seq_packets.write(0, mem_cell + 1);
    }

    action act_counter_seq_packets_get_and_clear() {
        bit<16> mem_cell;
        mem_cell = counter_seq_packets.read(0);
        counter_seq_packets.write(0, 0);
        meta.counter_seq_pkts = mem_cell;
    }

    action act_counter_recirc_packets_increment() {
        bit<16> mem_cell;
        mem_cell = counter_recirc_packets.read(0);
        counter_recirc_packets.write(0, mem_cell + 1);
    }

    action act_counter_recirc_packets_get_and_clear() {
        bit<16> mem_cell;
        mem_cell = counter_recirc_packets.read(0);
        counter_recirc_packets.write(0, 0);
        meta.counter_recirc_pkts = mem_cell;
    }

    action act_counter_ack_packets_increment() {
        bit<8> mem_cell;
        mem_cell = counter_ack_packets.read(0);
        counter_ack_packets.write(0, mem_cell + 1);
    }

    action act_counter_ack_packets_get_and_clear() {
        bit<8> mem_cell;
        mem_cell = counter_ack_packets.read(0);
        counter_ack_packets.write(0, 0);
        meta.counter_ack_pkts = mem_cell;
    }

    table tab_process_counter_seq_packets {
        const size = 2;
        key = {
            meta.packet_status: ternary;
            meta.packet_type: ternary;
        }
        actions = {
            act_counter_seq_packets_increment;
            act_counter_seq_packets_get_and_clear;
            no_action;
        }
        const default_action = no_action();
        const entries = {
            ( 86, _ ) : act_counter_seq_packets_get_and_clear();
            ( _, STATE_TCP_SEQ_DIRECTION ) : act_counter_seq_packets_increment();
        }
    }

    table tab_process_counter_action_recirc_packets {
        const size = 2;
        key = {
            meta.packet_status: ternary;
            meta.p4rtt_recirc_valid: exact;
        }
        actions = {
            act_counter_recirc_packets_increment;
            act_counter_recirc_packets_get_and_clear;
            no_action;
        }
        const default_action = no_action();
        const entries = {
            ( 86, false ) : act_counter_recirc_packets_get_and_clear();
            ( _, true ) : act_counter_recirc_packets_increment();
        }
    }

    table tab_process_counter_ack_packets {
        const size = 3;
        key = {
            meta.packet_status: ternary;
            meta.packet_type: ternary;
        }
        actions = {
            act_counter_ack_packets_increment;
            act_counter_ack_packets_get_and_clear;
            no_action;
        }
        const default_action = no_action();
        const entries = {
            ( 86, _ ) : act_counter_ack_packets_get_and_clear();
            ( _, STATE_TCP_BOTH_DIRECTIONS ) : act_counter_ack_packets_increment();
            ( _, STATE_TCP_ACK_DIRECTION ) : act_counter_ack_packets_increment();
        }
    }

    @noWarn("invalid-header")
    action act_set_rtt_sample_packet_headers() {
        ipv4_addr_t temp_addr;
        bit<16> report_src_port;
        bit<16> report_dst_port;
        expected_ack_t report_ack_no;

        temp_addr = hdr.ipv4.src_addr;
        report_src_port = hdr.tcp.dst_port;
        report_dst_port = hdr.tcp.src_port;
        report_ack_no = hdr.tcp.ack_no;

        hdr.ipv4.version = 4w0x4;
        hdr.ipv4.ihl = 4w0x5;
        hdr.ipv4.diffserv = meta.counter_ack_pkts + 1;
        hdr.ipv4.identification = meta.counter_seq_pkts;
        hdr.ipv4.protocol = IP_PROTOCOL_UDP;
        hdr.ipv4.src_addr = hdr.ipv4.dst_addr;
        hdr.ipv4.dst_addr = temp_addr;

        hdr.tcp.setInvalid();
        hdr.rtt_report.setValid();
        hdr.rtt_report.src_port = report_src_port;
        hdr.rtt_report.dst_port = report_dst_port;
        hdr.rtt_report.total_length = 20;
        hdr.rtt_report.checksum = meta.counter_recirc_pkts;
        hdr.rtt_report.ack_no = report_ack_no;
        hdr.rtt_report.pt_tstamp = meta.curr_packet_rec.timestamp;
        hdr.rtt_report.rtt = meta.sampled_rtt;
    }

    apply {
        act_extract_bridged_metadata();
        bool is_fti_replica = (meta.work_role == WORK_MAKE_FTI) &&
            (istd.egress_port == PSA_PORT_RECIRCULATE);
        bool is_report_replica = (meta.work_role == WORK_MAKE_RTT_REPORT) &&
            (istd.egress_port == (PortId_t)REPORT_RTT_PORT);
        bool is_normal_fork_replica = (meta.work_role != WORK_NONE) &&
            (istd.packet_path == PSA_PacketPath_t.NORMAL_MULTICAST) &&
            !is_fti_replica &&
            !is_report_replica;
        meta.p4rtt_recirc_valid = hdr.p4rtt_recirc.isValid();

        if (is_fti_replica) {
            // Materialize the multicast internal replica into a recirc work packet.
            act_set_for_recirculation();
            hdr.p4rtt_recirc.recirc_type = STATE_FLOW_TABLE_INSERT_IN;
            hdr.p4rtt_recirc.first_packet_type = meta.packet_type;
            act_assign_curr_fields_to_recirc_curr_flow_header();
            act_assign_fresh_curr_fields_to_recirc_curr_packet_header();
            act_assign_first_records_to_recirc_headers();
            act_set_initial_recirc_counts();
            meta.drop_packet = false;
        } else if (is_report_replica) {
            if (meta.ft_update_status == MR_STATUS_CONTINUE) {
                ack_set_curr_packet_record();
                meta.packet_status = 85;
                act_compute_index_packet_table_stage_0();
                act_get_match_packet_table_stage_0_packet_signature();
                act_get_match_packet_table_stage_0_eack();

                if (meta.do_packet_signatures_match && meta.do_packet_eacks_match) {
                    meta.packet_status = 86;
                    act_delete_packet_table_stage_0_timestamp_sample_rtt();
                    meta.sampled_rtt = meta.ingress_tstamp - meta.curr_packet_rec.timestamp;
                    act_set_rtt_sample_packet_headers();
                    meta.drop_packet = false;
                } else {
                    meta.drop_packet = true;
                }
            } else {
                // ACK candidate forked for report path but not eligible to emit.
                meta.drop_packet = true;
            }
        } else if (is_normal_fork_replica &&
                hdr.ipv4.isValid() &&
                hdr.tcp.isValid() &&
                !hdr.p4rtt_recirc.isValid()) {
            // Normal multicast replica: forward unchanged.
            meta.drop_packet = false;
        } else {
            tab_determine_flow_recirculation_status.apply();

            if (meta.packet_status == 50 && !hdr.p4rtt_recirc.isValid()) {
                // Invariant guard: status 50 is reserved for internal recirc work items.
                meta.drop_packet = true;
            } else if (meta.packet_status == 50 && meta.recirculate_flow_record) {
                act_set_for_recirculation();
                act_assign_curr_fields_to_recirc_curr_flow_header();
                act_increment_flow_recirc_count();
                meta.packet_status = 51;
            } else if (meta.packet_status == 50 &&
                    meta.packet_type == STATE_FLOW_TABLE_INSERT_IN) {
                act_extract_recirc_packet_header_into_curr_records_for_fti_pin();
                meta.packet_status = 52;
            } else if (meta.packet_status == 50 &&
                    meta.packet_type == STATE_FLOW_EVICTED_PACKET_PENDING) {
                act_extract_recirc_packet_header_into_curr_records_for_fte_pre();
                meta.packet_status = 52;
            } else if (meta.packet_status == 61) {
                act_extract_recirc_packet_headers_only_into_curr_records();
                subtract_for_comparison_staleness_right();
                subtract_for_comparison_staleness_left();

                if ((meta.sub_result_eack_comparison_right == 0 ||
                        meta.sub_result_eack_comparison_right[31:31] == 0) &&
                        meta.sub_result_eack_comparison_left[31:31] == 0) {
                    meta.packet_status = 62;
                }
            } else if (meta.ft_update_status == MR_STATUS_NONE &&
                    meta.packet_type == STATE_TCP_SEQ_DIRECTION &&
                    !((istd.packet_path == PSA_PacketPath_t.NORMAL ||
                       istd.packet_path == PSA_PacketPath_t.NORMAL_UNICAST ||
                       istd.packet_path == PSA_PacketPath_t.NORMAL_MULTICAST) &&
                      meta.work_role == WORK_MAKE_FTI)) {
                // Internal SEQ work (clone/recirc) can enter PT insert.
                // Normal SEQ miss packets should stay on forwarding path.
                ack_set_curr_packet_record();
                meta.packet_status = 52;
            } else if (meta.ft_update_status == MR_STATUS_CONTINUE &&
                    meta.packet_type == STATE_TCP_SEQ_DIRECTION) {
                ack_set_curr_packet_record();
                meta.packet_status = 79;
            } else if ((meta.packet_status == 83 || meta.packet_status == 84) &&
                    meta.ft_update_status == MR_STATUS_CONTINUE) {
                ack_set_curr_packet_record();
                meta.packet_status = 85;
            }

            act_compute_index_packet_table_stage_0();

            // BMv2/PSA can miss egress tables keyed on metadata that was updated
            // earlier in the same egress pass. Execute the PT actions directly to
            // preserve the original table semantics without relying on those keys.
            if (meta.packet_status == 52 ||
                    meta.packet_status == 62 ||
                    meta.packet_status == 79) {
                act_set_packet_table_stage_0_packet_signature();
            } else if (meta.packet_status == 85) {
                act_get_match_packet_table_stage_0_packet_signature();
            }

            if (meta.packet_status == 52 ||
                    meta.packet_status == 62 ||
                    meta.packet_status == 79) {
                act_set_packet_table_stage_0_eack();
            } else if (meta.packet_status == 85) {
                act_get_match_packet_table_stage_0_eack();
            }

            if (meta.packet_status == 85 &&
                    meta.do_packet_signatures_match &&
                    meta.do_packet_eacks_match) {
                meta.packet_status = 86;
            }

            if (meta.packet_status == 52 ||
                    meta.packet_status == 62 ||
                    meta.packet_status == 79) {
                act_set_packet_table_stage_0_timestamp();
            } else if (meta.packet_status == 86) {
                act_delete_packet_table_stage_0_timestamp_sample_rtt();
            }

            if (meta.packet_status == 62) {
                subtract_for_comparison_packet_table_cycle();
            }

            tab_determine_packet_recirculation_status.apply();

            tab_process_counter_seq_packets.apply();
            tab_process_counter_action_recirc_packets.apply();
            tab_process_counter_ack_packets.apply();

            if ((meta.packet_status == 52 || meta.packet_status == 62) &&
                    meta.recirculate_packet_record) {
                act_set_for_recirculation();
                act_assign_curr_fields_to_recirc_curr_packet_only_header();
                act_increment_packet_recirc_count();
            } else if (meta.packet_status == 86) {
                meta.sampled_rtt = meta.ingress_tstamp - meta.curr_packet_rec.timestamp;
                act_set_rtt_sample_packet_headers();
                meta.drop_packet = false;
            } else if (meta.packet_type == STATE_TCP_BOTH_DIRECTIONS) {
                // Raw-TCP SEQ-copy recirculation flavor: leave IPv4/TCP intact.
                meta.drop_packet = false;
            } else if (hdr.ipv4.isValid() && hdr.tcp.isValid() && !hdr.p4rtt_recirc.isValid()) {
                // Non-actionable TCP packets must still be forwarded (e.g., handshake/control).
                meta.drop_packet = false;
            }
        }

        tab_set_outgoing_packet_type.apply();

        if (meta.drop_packet) {
            ostd.drop = true;
        } else {
            ostd.drop = false;
        }
    }
}

control EgressDeparserImpl(
        packet_out pkt,
        out empty_metadata_t clone_e2e_meta,
        out recirc_metadata_t recirc_meta,
        inout header_t hdr,
        in metadata_t meta,
        in psa_egress_output_metadata_t istd,
        in psa_egress_deparser_input_metadata_t edstd) {
    apply {
        // After egress control, bridged_md is invalid; emit first so wire packet matches ingress order.
        pkt.emit(hdr.bridged_md);
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.ipv4);
        pkt.emit(hdr.p4rtt_recirc);
        pkt.emit(hdr.tcp);
        pkt.emit(hdr.rtt_report);
    }
}

IngressPipeline(
        IngressParserImpl(),
        IngressControlImpl(),
        IngressDeparserImpl()) ip;

EgressPipeline(
        EgressParserImpl(),
        EgressControlImpl(),
        EgressDeparserImpl()) ep;

PSA_Switch(
        ip,
        PacketReplicationEngine(),
        ep,
        BufferingQueueingEngine()) main;
