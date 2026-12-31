#ifndef SUBPARSER_H_INCLUDED
#define SUBPARSER_H_INCLUDED

#include <string>

#include "config/proxy.h"

enum class ConfType
{
    Unknow,
    SS,
    SSR,
    V2Ray,
    SSConf,
    SSTap,
    Netch,
    SOCKS,
    HTTP,
    SUB,
    Local
};

void vmessConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add, const std::string &port, const std::string &type, const std::string &id, const std::string &aid, const std::string &net, const std::string &cipher, const std::string &path, const std::string &host, const std::string &edge, const std::string &tls, const std::string &sni, const std::vector<std::string> &alpnList, tribool udp = tribool(), tribool tfo = tribool(), tribool scv = tribool(), tribool tls13 = tribool(), const std::string &underlying_proxy = "", const std::string &fingerprint = "", const std::string &clientFingerprint = "", tribool v2ray_http_upgrade = tribool(), tribool v2ray_http_upgrade_fast_open = tribool(), const std::string &certificate = "", const std::string &certificate_key = "", tribool packet_addr = tribool(), tribool xudp = tribool());
void ssrConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &protocol, const std::string &method, const std::string &obfs, const std::string &password, const std::string &obfsparam, const std::string &protoparam, tribool udp = tribool(), tribool tfo = tribool(), tribool scv = tribool(), const std::string &underlying_proxy = "", const std::string &ip_version = "", tribool mptcp = tribool(), const std::string &interface_name = "", int routing_mark = 0);
void ssConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &method, const std::string &plugin, const std::string &pluginopts, tribool udp = tribool(), tribool tfo = tribool(), tribool scv = tribool(), tribool udp_over_tcp = tribool(), const std::string &underlying_proxy = "", const std::string &client_fingerprint = "", int udp_over_tcp_version = 0, const std::string &ip_version = "", tribool mptcp = tribool(), const std::string &interface_name = "", int routing_mark = 0);
void socksConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, tribool udp = tribool(), tribool tfo = tribool(), tribool scv = tribool(), const std::string &underlying_proxy = "", const std::string &ip_version = "", bool tls = false, const std::string &fingerprint = "", const std::string &certificate = "", const std::string &certificate_key = "", const std::string &sni = "");
void httpConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, bool tls, tribool tfo = tribool(), tribool scv = tribool(), tribool tls13 = tribool(), const std::string &underlying_proxy = "", const std::string &ip_version = "", const std::string &fingerprint = "", const std::string &certificate = "", const std::string &certificate_key = "", const std::string &sni = "", tribool udp = tribool());
void trojanConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &network, const std::string &host, const std::string &path, const std::string &fp, const std::string &sni, const std::vector<std::string> &alpnList, bool tlssecure, tribool udp = tribool(), tribool tfo = tribool(), tribool scv = tribool(), tribool tls13 = tribool(), const std::string &underlying_proxy = "", tribool v2ray_http_upgrade = tribool(), tribool v2ray_http_upgrade_fast_open = tribool(), const std::string &flow = "", tribool flow_show = tribool(), const std::string &certificate = "", const std::string &certificate_key = "", tribool ech_enable = tribool(), const std::string &ech_config = "", const std::string &ech_query_server_name = "");
void snellConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &obfs, const std::string &host, uint16_t version = 0, tribool udp = tribool(), tribool tfo = tribool(), tribool scv = tribool(), const std::string &underlying_proxy = "", const std::string &client_fingerprint = "", const std::string &obfs_password = "", uint16_t obfs_version = 0, const std::vector<std::string> &obfs_alpn = {}, const std::string &obfs_certificate = "", const std::string &obfs_private_key = "", tribool obfs_skip_cert_verify = tribool(), const std::string &obfs_fingerprint = "");
void hysteriaConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &ports, const std::string &protocol, const std::string &obfs_protocol, const std::string &up, const std::string &up_speed, const std::string &down, const std::string &down_speed, const std::string &auth, const std::string &auth_str, const std::string &obfs, const std::string &sni, const std::string &fingerprint, const std::string &ca, const std::string &ca_str, const std::string &recv_window_conn, const std::string &recv_window, const std::string &disable_mtu_discovery, const std::string &hop_interval, const std::string &alpn, tribool tfo = tribool(), tribool scv = tribool(), const std::string &underlying_proxy = "");
void hysteria2Construct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &ports, const std::string &up, const std::string &down, const std::string &password, const std::string &auth, const std::string &obfs, const std::string &obfs_password, const std::string &sni, const std::string &fingerprint, const std::string &ca, const std::string &ca_str, const std::string &cwnd, const std::string &hop_interval, const std::string &ech_enable, const std::string &ech_config, const std::string &initial_stream_receive_window, const std::string &max_stream_receive_window, const std::string &initial_connection_receive_window, const std::string &max_connection_receive_window, tribool udp = tribool(), tribool tfo = tribool(), tribool scv = tribool(), const std::string &underlying_proxy = "", const std::vector<std::string> &alpnList = {}, uint32_t obfs_min_packet_size = 0, uint32_t obfs_max_packet_size = 0, uint32_t udp_mtu = 0, tribool realm_enable = tribool(), const std::string &realm_server_url = "", const std::string &realm_token = "", const std::string &realm_id = "", const std::vector<std::string> &realm_stun_servers = {}, const std::string &realm_sni = "", tribool realm_skip_cert_verify = tribool(), const std::string &realm_fingerprint = "", const std::string &realm_certificate = "", const std::string &realm_private_key = "", const std::vector<std::string> &realm_alpn_list = {});
void masqueConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &private_key, const std::string &public_key, const std::string &ip, const std::string &ipv6, const std::string &mtu, const std::string &network, tribool udp, const std::string &underlying_proxy, const tribool &remote_dns_resolve, const StringArray &dnsservers, const std::string &congestion_controller, const std::string &sni = "", const std::string &cwnd = "");
void TUICConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &uuid, const std::string &password, const std::string &ip, const std::string &heartbeat_interval, const std::string &alpn, const std::string &disable_sni, const std::string &reduce_rtt, const std::string &request_timeout, const std::string &udp_relay_mode, const std::string &congestion_controller, const std::string &max_udp_relay_packet_size, const std::string &max_open_streams, const std::string &sni, const std::string &fast_open, const std::string &token, const std::string &version, tribool tfo, tribool scv, const std::string &underlying_proxy = "", tribool udp_over_stream = tribool(), int udp_over_stream_version = 0, const std::string &cwnd = "", const std::string &recv_window_conn = "", const std::string &recv_window = "", tribool disable_mtu_discovery = tribool(), const std::string &max_datagram_frame_size = "");
void wireguardConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &selfIp, const std::string &selfIpv6, const std::string &privKey, const std::string &pubKey, const std::string &psk, const string_array &dns, const std::string &mtu, const std::string &keepalive, const std::string &testUrl, const std::string &clientId, const tribool &udp, const std::string &underlying_proxy = "", const string_array &reserved = {}, const string_array &peers = {}, const std::string &dialer_proxy = "", tribool remote_dns_resolve = tribool(), const std::string &allowed_ips = "");
void gostRelayConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, bool tls, const std::string &sni, const std::string &fingerprint, const std::string &client_fingerprint, const std::string &certificate, const std::string &certificate_key, tribool udp = tribool(), tribool tfo = tribool(), tribool scv = tribool(), const std::string &underlying_proxy = "");
void anyTLSConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &sni, const std::vector<std::string> &alpnList, const std::string &fingerprint, const std::string &idle_session_check_interval, const std::string &idle_session_timeout, const std::string &min_idle_session, tribool tfo, tribool scv, tribool tls13 = tribool(), const std::string &underlying_proxy = "", const std::string &padding_scheme = "", const std::string &ip_version = "", tribool reuse = tribool(), tribool udp = tribool());
void vlessConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add, const std::string &port, const std::string &type, const std::string &uuid, const std::string &net, const std::string &cipher, const std::string &flow, const std::string &mode, const std::string &path, const std::string &host, const std::string &edge, const std::string &tls, const std::string &public_key, const std::string &short_id, const std::string &fingerprint, const std::string &sni, const std::vector<std::string> &alpnList,const std::string &packet_encoding, const std::string &encryption, tribool udp = tribool(), tribool tfo = tribool(), tribool scv = tribool(), tribool tls13 = tribool(),const std::string& underlying_proxy="", tribool v2ray_http_upgrade = tribool(), tribool v2ray_http_upgrade_fast_open = tribool(), tribool packet_addr = tribool(), tribool xudp = tribool(), const std::string &certificate = "", const std::string &certificate_key = "", const std::string &spider_x = "", const std::string &client_fingerprint = "");
void mieruConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &port, const std::string &password, const std::string &host, const std::string &ports, const std::string &username,const std::string &multiplexing, const std::string &transfer_protocol, tribool udp, tribool tfo, tribool scv, tribool tls13, const std::string &underlying_proxy, const std::string &port_range = "", const std::string &handshake_mode = "", const std::string &traffic_pattern = "");
void sudokuConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &key, const std::string &aead, const std::string &padding_min, const std::string &padding_max, double padding_rate, const std::string &ascii, const std::string &http_mask, const std::string &http_mask_mode, const std::string &http_mask_tls, const std::string &http_mask_host, const std::string &http_mask_multiplex, const std::string &enable_pure_downlink, const std::string &disable_http_mask, const std::string &path_root, const std::string &handshake_timeout, const std::string &custom_table, const std::vector<std::string> &custom_tables, const std::string &server_key, const std::string &udp_mode, int conns, const std::string &underlying_proxy);
void trusttunnelConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, const std::string &sni, const std::vector<std::string> &alpnList, const std::string &client_fingerprint, tribool health_check, tribool udp, tribool scv, tribool quic, const std::string &congestion_controller, const std::string &underlying_proxy);
void shadowQuicConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, const std::string &sni, const std::vector<std::string> &alpnList, const std::vector<std::string> &quic_versions, const std::string &congestion_controller, const std::string &cwnd, const std::string &bbr_profile, const std::string &recv_window_conn, const std::string &recv_window, const std::string &max_open_streams, const std::string &max_datagram_frame_size, const std::string &keep_alive_interval, tribool udp_over_stream, tribool zero_rtt, tribool disable_mtu_discovery, tribool udp, tribool tfo, tribool scv, const std::string &underlying_proxy = "");
void naiveConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, const std::string &sni, const std::string &protocol, int insecure_concurrency, const std::string &extra_headers, uint32_t idle_timeout, uint32_t tunnel_timeout, tribool udp, tribool tfo, tribool scv, const std::string &underlying_proxy = "");
void tsubasaConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, tribool udp, tribool tfo, tribool scv, const std::string &underlying_proxy = "");

void explodeOpenVPN(std::string openvpn, Proxy &node);
void explodeVmess(std::string vmess, Proxy &node);
void explodeSSR(std::string ssr, Proxy &node);
void explodeSS(std::string ss, Proxy &node);
void explodeTrojan(std::string trojan, Proxy &node);
void explodeWireguard(std::string wg, Proxy &node);
void explodeHysteria(std::string hysteria, Proxy &node);
void explodeHysteria2(std::string hysteria2, Proxy &node);
void explodeMasque(std::string masque, Proxy &node);
void explodeTUIC(std::string TUIC, Proxy &node);
void explodeAnyTLS(std::string anytls, Proxy &node);
void explodeVLESS(std::string vless, Proxy &node);
void explodeMierus(std::string mieru, Proxy &node);
void explodeQuan(const std::string &quan, Proxy &node);
void explodeStdVMess(std::string vmess, Proxy &node);
void explodeShadowrocket(std::string kit, Proxy &node);
void explodeKitsunebi(std::string kit, Proxy &node);
void explodeStdWireguard(std::string wg, Proxy &node);
void explodeStdHysteria(std::string hysteria, Proxy &node);
void explodeStdHysteria2(std::string hysteria2, Proxy &node);
void explodeStdMasque(std::string masque, Proxy &node);
void explodeStdTUIC(std::string TUIC, Proxy &node);
void explodeStdAnyTLS(std::string anytls, Proxy &node);
void explodeStdVLESS(std::string vless, Proxy &node);
void explodeStdMieru(std::string mieru, Proxy &node);
void explodeStdSudoku(std::string sudoku, Proxy &node);
void explodeStdTrustTunnel(std::string trusttunnel, Proxy &node);
void explodeTTDeepLink(std::string tt, Proxy &node);
void explodeSudoku(std::string sudoku, Proxy &node);
void explodeTrustTunnel(std::string trusttunnel, Proxy &node);
void explodeStdOpenVPN(std::string openvpn, Proxy &node);
void explodeNaive(std::string naive, Proxy &node);
void explodeStdNaive(std::string naive, Proxy &node);
void explodeTsubasa(std::string tsubasa, Proxy &node);
void explodeStdTsubasa(std::string tsubasa, Proxy &node);

/// Parse a link
void explode(const std::string &link, Proxy &node);
void explodeSSD(std::string link, std::vector<Proxy> &nodes);
void explodeSub(std::string sub, std::vector<Proxy> &nodes);
int explodeConf(const std::string &filepath, std::vector<Proxy> &nodes);
int explodeConfContent(const std::string &content, std::vector<Proxy> &nodes);

#endif // SUBPARSER_H_INCLUDED
