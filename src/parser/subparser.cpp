#include <string>
#include <map>
#include <sstream>

#include "utils/base64/base64.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/regexp.h"
#include "utils/string.h"
#include "utils/string_hash.h"
#include "utils/urlencode.h"
#include "utils/yamlcpp_extra.h"
#include "config/proxy.h"
#include "handler/settings.h"
#include "subparser.h"

using namespace rapidjson;
using namespace rapidjson_ext;
using namespace YAML;

string_array ss_ciphers = {"none", "rc4-md5", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb", "bf-cfb", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "chacha8-ietf-poly1305", "xchacha8-ietf-poly1305", "rabbit128-poly1305", "aes-128-ccm", "aes-192-ccm", "aes-256-ccm", "aes-128-gcm-siv", "aes-256-gcm-siv", "aegis-128l", "aegis-256", "aez-384", "deoxys-ii-256-128", "lea-128-gcm", "lea-192-gcm", "lea-256-gcm", "ascon128", "ascon128a", "salsa20", "chacha20", "chacha20-ietf", "xchacha20", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "2022-blake3-chacha12-poly1305", "2022-blake3-chacha8-poly1305", "2022-blake3-aes-128-ccm", "2022-blake3-aes-256-ccm"};
string_array ssr_ciphers = {"none", "table", "rc4", "rc4-md5", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "bf-cfb", "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb", "cast5-cfb", "des-cfb", "idea-cfb", "rc2-cfb", "seed-cfb", "salsa20", "xsalsa20", "chacha20", "chacha20-ietf", "xchacha20"};

std::map<std::string, std::string> parsedMD5;
std::string modSSMD5 = "f7653207090ce3389115e9c88541afe0";

// QX tls-alpn hex decoding
static string_array hexToAlpnList(const std::string &hexStr)
{
    string_array result;
    size_t i = 0;
    while(i + 1 < hexStr.size())
    {
        if(hexStr[i] == ':') { i++; continue; }
        unsigned char len = (unsigned char)std::stoul(hexStr.substr(i, 2), nullptr, 16);
        i += 2;
        if(len == 0 || i + (size_t)len * 2 > hexStr.size()) break;
        std::string alpn;
        for(size_t j = 0; j < len; j++)
        {
            alpn += (char)std::stoul(hexStr.substr(i, 2), nullptr, 16);
            i += 2;
        }
        result.push_back(alpn);
    }
    return result;
}

//remake from speedtestutil

void commonConstruct(Proxy &node, ProxyType type, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const tribool &udp, const tribool &tfo, const tribool &scv, const tribool &tls13,  const std::string& underlying_proxy)
{
    node.Type = type;
    node.Group = group;
    node.Remark = remarks;
    node.Hostname = server;
    node.UnderlyingProxy = underlying_proxy;
    node.Port = to_int(port);
    node.UDP = udp;
    node.TCPFastOpen = tfo;
    node.AllowInsecure = scv;
    node.TLS13 = tls13;
}

void vmessConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add, const std::string &port, const std::string &type, const std::string &id, const std::string &aid, const std::string &net, const std::string &cipher, const std::string &path, const std::string &host, const std::string &edge, const std::string &tls, const std::string &sni, const std::vector<std::string> &alpnList, tribool udp, tribool tfo, tribool scv, tribool tls13, const std::string &underlying_proxy, const std::string &fingerprint, const std::string &clientFingerprint, tribool v2ray_http_upgrade, tribool v2ray_http_upgrade_fast_open, const std::string &certificate, const std::string &certificate_key, tribool packet_addr, tribool xudp)
{
    commonConstruct(node, ProxyType::VMess, group, remarks, add, port, udp, tfo, scv, tls13, underlying_proxy);
    node.UserId = id.empty() ? "00000000-0000-0000-0000-000000000000" : id;
    node.AlterId = to_int(aid);
    node.EncryptMethod = cipher;
    node.TransferProtocol = net.empty() ? "tcp" : net;
    node.Edge = edge;
    node.ServerName = sni;
    node.Fingerprint = fingerprint;
    node.ClientFingerprint = clientFingerprint;
    if(!certificate.empty()) node.Certificate = certificate;
    if(!certificate_key.empty()) node.CertificateKey = certificate_key;
    if(!alpnList.empty())
        node.AlpnList = alpnList;

    if(net == "quic")
    {
        node.QUICSecure = host;
        node.QUICSecret = path;
    }
    else
    {
        node.Host = (host.empty() && !isIPv4(add) && !isIPv6(add)) ? add.data() : trim(host);
        node.Path = path.empty() ? "/" : trim(path);
        node.WsPath = path;
    }
    node.FakeType = type;
    node.TLSSecure = tls == "tls";
    node.TLSStr = tls;
    if(!path.empty() && net == "ws")
    {
        std::string::size_type pos = path.find("?");
        if(pos != std::string::npos)
        {
            std::string query = path.substr(pos + 1);
            node.Path = path.substr(0, pos);
            if(query.find("ed=") != std::string::npos)
            {
                node.WsEarlyDataHeaderName = "Sec-WebSocket-Protocol";
                std::string::size_type ed_pos = query.find("ed=");
                if(ed_pos != std::string::npos)
                {
                    std::string ed_param = query.substr(ed_pos + 3);
                    std::string::size_type next_param = ed_param.find("&");
                    if(next_param != std::string::npos)
                    {
                        ed_param = ed_param.substr(0, next_param);
                    }
                        node.WsMaxEarlyData = to_int(ed_param, 0);
                }
            }
        }
    }
    node.V2rayHttpUpgrade = v2ray_http_upgrade;
    node.V2rayHttpUpgradeFastOpen = v2ray_http_upgrade_fast_open;
    if(!packet_addr.is_undef())
        node.PacketAddr = packet_addr;
    if(!xudp.is_undef())
        node.XUDP = xudp;
}

void ssrConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &protocol, const std::string &method, const std::string &obfs, const std::string &password, const std::string &obfsparam, const std::string &protoparam, tribool udp, tribool tfo, tribool scv, const std::string& underlying_proxy, const std::string &ip_version, tribool mptcp, const std::string &interface_name, int routing_mark)
{
    commonConstruct(node, ProxyType::ShadowsocksR, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Password = password;
    node.EncryptMethod = method;
    node.Protocol = protocol;
    node.ProtocolParam = protoparam;
    node.OBFS = obfs;
    node.OBFSParam = obfsparam;
    if(!ip_version.empty())
        node.IPVersion = ip_version;
    if(!mptcp.is_undef())
        node.MPTCP = mptcp;
    if(!interface_name.empty())
        node.InterfaceName = interface_name;
    if(routing_mark > 0)
        node.RoutingMark = routing_mark;
}

void ssConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &method, const std::string &plugin, const std::string &pluginopts, tribool udp, tribool tfo, tribool scv, tribool udp_over_tcp, const std::string& underlying_proxy, const std::string &client_fingerprint, int udp_over_tcp_version, const std::string &ip_version, tribool mptcp, const std::string &interface_name, int routing_mark)
{
    commonConstruct(node, ProxyType::Shadowsocks, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Password = password;
    node.EncryptMethod = method;
    node.Plugin = plugin;
    node.PluginOption = pluginopts;
    node.UDPoverTCP = udp_over_tcp;
    node.ClientFingerprint = client_fingerprint;
    node.UDPOverTCPVersion = udp_over_tcp_version;
    if(!ip_version.empty())
        node.IPVersion = ip_version;
    if(!mptcp.is_undef())
        node.MPTCP = mptcp;
    if(!interface_name.empty())
        node.InterfaceName = interface_name;
    if(routing_mark > 0)
        node.RoutingMark = routing_mark;
    std::string fingerprint = getUrlArg(pluginopts, "fingerprint");
    if(!fingerprint.empty())
        node.Fingerprint = fingerprint;
    if(plugin == "kcptun")
    {
        std::string key = getUrlArg(pluginopts, "key");
        if(!key.empty())
            node.KCPKey = key;
        std::string crypt = getUrlArg(pluginopts, "crypt");
        if(!crypt.empty())
            node.KCPCrypt = crypt;
        std::string mode = getUrlArg(pluginopts, "mode");
        if(!mode.empty())
            node.KCPMode = mode;
        std::string conn = getUrlArg(pluginopts, "conn");
        if(!conn.empty())
            node.KCPConn = to_int(conn);
        std::string autoexpire = getUrlArg(pluginopts, "autoexpire");
        if(!autoexpire.empty())
            node.KCPAutoExpire = to_int(autoexpire);
        std::string scavengettl = getUrlArg(pluginopts, "scavengettl");
        if(!scavengettl.empty())
            node.KCPScavengeTTL = to_int(scavengettl);
        std::string mtu = getUrlArg(pluginopts, "mtu");
        if(!mtu.empty())
            node.KCPMtu = to_int(mtu);
        std::string ratelimit = getUrlArg(pluginopts, "ratelimit");
        if(!ratelimit.empty())
            node.KCPRateLimit = to_int(ratelimit);
        std::string sndwnd = getUrlArg(pluginopts, "sndwnd");
        if(!sndwnd.empty())
            node.KCPSndWnd = to_int(sndwnd);
        std::string rcvwnd = getUrlArg(pluginopts, "rcvwnd");
        if(!rcvwnd.empty())
            node.KCPRcvWnd = to_int(rcvwnd);
        std::string datashard = getUrlArg(pluginopts, "datashard");
        if(!datashard.empty())
            node.KCPDataShard = to_int(datashard);
        std::string parityshard = getUrlArg(pluginopts, "parityshard");
        if(!parityshard.empty())
            node.KCPParityShard = to_int(parityshard);
        std::string dscp = getUrlArg(pluginopts, "dscp");
        if(!dscp.empty())
            node.KCPDSCP = to_int(dscp);
        std::string nocomp = getUrlArg(pluginopts, "nocomp");
        if(!nocomp.empty())
            node.KCPNoComp = to_int(nocomp);
        std::string acknodelay = getUrlArg(pluginopts, "acknodelay");
        if(!acknodelay.empty())
            node.KCPAckNoDelay = to_int(acknodelay);
        std::string nodelay = getUrlArg(pluginopts, "nodelay");
        if(!nodelay.empty())
            node.KCPNodelay = to_int(nodelay);
        std::string interval = getUrlArg(pluginopts, "interval");
        if(!interval.empty())
            node.KCPInterval = to_int(interval);
        std::string resend = getUrlArg(pluginopts, "resend");
        if(!resend.empty())
            node.KCPResend = to_int(resend);
        std::string sockbuf = getUrlArg(pluginopts, "sockbuf");
        if(!sockbuf.empty())
            node.KCPSockbuf = to_int(sockbuf);
        std::string smuxver = getUrlArg(pluginopts, "smuxver");
        if(!smuxver.empty())
            node.KCPSmuxver = to_int(smuxver);
        std::string smuxbuf = getUrlArg(pluginopts, "smuxbuf");
        if(!smuxbuf.empty())
            node.KCPSmuxbuf = to_int(smuxbuf);
        std::string framesize = getUrlArg(pluginopts, "framesize");
        if(!framesize.empty())
            node.KCPFramesize = to_int(framesize);
        std::string streambuf = getUrlArg(pluginopts, "streambuf");
        if(!streambuf.empty())
            node.KCPStreambuf = to_int(streambuf);
        std::string keepalive = getUrlArg(pluginopts, "keepalive");
        if(!keepalive.empty())
            node.KCPKeepalive = to_int(keepalive);
    }
}

void socksConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, tribool udp, tribool tfo, tribool scv, const std::string& underlying_proxy, const std::string& ip_version, bool tls, const std::string& fingerprint, const std::string& certificate, const std::string& certificate_key, const std::string& sni)
{
    commonConstruct(node, ProxyType::SOCKS5, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Username = username;
    node.Password = password;
    if(!ip_version.empty())
        node.IPVersion = ip_version;
    node.TLSSecure = tls;
    if(!fingerprint.empty())
        node.Fingerprint = fingerprint;
    if(!certificate.empty())
        node.Certificate = certificate;
    if(!certificate_key.empty())
        node.CertificateKey = certificate_key;
    if(!sni.empty())
        node.ServerName = sni;
}

void httpConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, bool tls, tribool tfo, tribool scv, tribool tls13, const std::string& underlying_proxy, const std::string& ip_version, const std::string& fingerprint, const std::string& certificate, const std::string& certificate_key, const std::string& sni, tribool udp)
{
    commonConstruct(node, tls ? ProxyType::HTTPS : ProxyType::HTTP, group, remarks, server, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Username = username;
    node.Password = password;
    node.TLSSecure = tls;
    if(!ip_version.empty())
        node.IPVersion = ip_version;
    if(!fingerprint.empty())
        node.Fingerprint = fingerprint;
    if(!certificate.empty())
        node.Certificate = certificate;
    if(!certificate_key.empty())
        node.CertificateKey = certificate_key;
    if(!sni.empty())
        node.ServerName = sni;
}

void trojanConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &network, const std::string &host, const std::string &path, const std::string &fp, const std::string &sni, const std::vector<std::string> &alpnList, bool tlssecure, tribool udp, tribool tfo, tribool scv, tribool tls13, const std::string &underlying_proxy, tribool v2ray_http_upgrade, tribool v2ray_http_upgrade_fast_open, const std::string &flow, tribool flow_show, const std::string &certificate, const std::string &certificate_key, tribool ech_enable, const std::string &ech_config, const std::string &ech_query_server_name)
{
    commonConstruct(node, ProxyType::Trojan, group, remarks, server, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Password = password;
    node.Host = host;
    node.TLSSecure = tlssecure;
    node.TransferProtocol = network.empty() ? "tcp" : network;
    node.Path = path;
    node.ClientFingerprint = fp;
    node.ServerName = sni;
    node.AlpnList = alpnList;
    if(!flow.empty())
        node.Flow = flow;
    if(!flow_show.is_undef())
        node.FlowShow = flow_show;
    if(!certificate.empty())
        node.Certificate = certificate;
    if(!certificate_key.empty())
        node.CertificateKey = certificate_key;
    if(!ech_enable.is_undef())
        node.EchEnable = ech_enable;
    if(!ech_config.empty())
        node.EchConfig = ech_config;
    if(!ech_query_server_name.empty())
        node.EchQueryServerName = ech_query_server_name;
    if(network == "grpc")
        node.GrpcServiceName = path;
    else if(network == "ws")
        node.WsPath = path;
    node.V2rayHttpUpgrade = v2ray_http_upgrade;
    node.V2rayHttpUpgradeFastOpen = v2ray_http_upgrade_fast_open;
}

void snellConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &obfs, const std::string &host, uint16_t version, tribool udp, tribool tfo, tribool scv, const std::string& underlying_proxy, const std::string &client_fingerprint, const std::string &obfs_password, uint16_t obfs_version, const std::vector<std::string> &obfs_alpn, const std::string &obfs_certificate, const std::string &obfs_private_key, tribool obfs_skip_cert_verify, const std::string &obfs_fingerprint)
{
    commonConstruct(node, ProxyType::Snell, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Password = password;
    node.OBFS = obfs;
    node.Host = host;
    node.SnellVersion = version;
    if(!client_fingerprint.empty())
        node.ClientFingerprint = client_fingerprint;
    if(!obfs_password.empty())
        node.ObfsPassword = obfs_password;
    if(obfs_version > 0)
        node.ObfsVersion = obfs_version;
    if(!obfs_alpn.empty())
        node.ObfsAlpn = obfs_alpn;
    if(!obfs_certificate.empty())
        node.ObfsCertificate = obfs_certificate;
    if(!obfs_private_key.empty())
        node.ObfsPrivateKey = obfs_private_key;
    if(!obfs_skip_cert_verify.is_undef())
        node.ObfsSkipCertVerify = obfs_skip_cert_verify;
    if(!obfs_fingerprint.empty())
        node.ObfsFingerprint = obfs_fingerprint;
}

void wireguardConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &selfIp, const std::string &selfIpv6, const std::string &privKey, const std::string &pubKey, const std::string &psk, const string_array &dns, const std::string &mtu, const std::string &keepalive, const std::string &testUrl, const std::string &clientId, const tribool &udp, const std::string& underlying_proxy, const string_array &reserved, const string_array &peers, const std::string &dialer_proxy, tribool remote_dns_resolve, const std::string &allowed_ips)
{
    commonConstruct(node, ProxyType::WireGuard, group, remarks, server, port, udp, tribool(), tribool(), tribool(), underlying_proxy);
    node.SelfIP = selfIp;
    node.SelfIPv6 = selfIpv6;
    node.PrivateKey = privKey;
    node.PublicKey = pubKey;
    node.PreSharedKey = psk;
    node.DnsServers = dns;
    node.Mtu = to_int(mtu);
    node.KeepAlive = to_int(keepalive);
    node.TestUrl = testUrl;
    node.ClientId = clientId;
    if(!reserved.empty())
        node.Reserved = reserved;
    if(!peers.empty())
        node.Peers = peers;
    if(!dialer_proxy.empty())
        node.DialerProxy = dialer_proxy;
    if(!remote_dns_resolve.is_undef())
        node.RemoteDnsResolve = remote_dns_resolve;
    if(!allowed_ips.empty())
        node.AllowedIPs = allowed_ips;
}

void openvpnConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &proto, const std::string &dev, const std::string &cipher, const std::string &auth, const std::string &ca, const std::string &cert, const std::string &key, const std::string &tls_crypt, const std::string &mtu, tribool udp, const std::string &underlying_proxy, tribool remote_dns_resolve, const string_array &dns, const StringMap &peer_info, const std::string &username, const std::string &password, const std::string &comp_lzo, uint32_t ping, uint32_t ping_restart, const std::string &tls_auth, const std::string &key_direction, uint32_t handshake_timeout)
{
    commonConstruct(node, ProxyType::OpenVPN, group, remarks, server, port, udp, tribool(), tribool(), tribool(), underlying_proxy);
    node.TransferProtocol = proto.empty() ? "udp" : toLower(trim(proto));
    node.OpenVPNDev = dev;
    node.EncryptMethod = cipher;
    node.Auth = auth;
    node.Ca = ca;
    node.Certificate = cert;
    node.CertificateKey = key;
    node.OpenVPNTLSCrypt = tls_crypt;
    node.OpenVPNTLSAuth = tls_auth;
    node.OpenVPNKeyDirection = key_direction;
    node.RemoteDnsResolve = remote_dns_resolve;
    node.DnsServers = dns;
    if(!mtu.empty())
        node.Mtu = to_int(mtu);
    if(!peer_info.empty())
        node.OpenVPNPeerInfo = peer_info;
    if(!username.empty())
        node.Username = username;
    if(!password.empty())
        node.Password = password;
    if(!comp_lzo.empty())
        node.CompLZO = comp_lzo;
    if(ping > 0)
        node.OpenVPNPing = ping;
    if(ping_restart > 0)
        node.OpenVPNPingRestart = ping_restart;
    if(handshake_timeout > 0)
        node.OpenVPNHandshakeTimeout = handshake_timeout;
}

void hysteriaConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &ports, const std::string &protocol, const std::string &obfs_protocol, const std::string &up, const std::string &up_speed, const std::string &down, const std::string &down_speed, const std::string &auth, const std::string &auth_str, const std::string &obfs, const std::string &sni, const std::string &fingerprint, const std::string &ca, const std::string &ca_str, const std::string &recv_window_conn, const std::string &recv_window, const std::string &disable_mtu_discovery, const std::string &hop_interval, const std::vector<std::string> &alpnList, const std::string &alpn, tribool tfo, tribool scv, const std::string &underlying_proxy)
{
    commonConstruct(node, ProxyType::Hysteria, group, remarks, server, port, tribool(), tfo, scv, tribool(), underlying_proxy);
    node.TLSSecure = true; // Hysteria always runs over QUIC TLS
    node.Ports = ports;
    node.Protocol = protocol;
    node.OBFSParam = obfs_protocol;
    if (!up.empty())
    {
        if (up.length() > 4 && up.find("bps") == up.length() - 3)
        {
            node.Up = up;
            node.UpSpeed = to_int(regReplace(up, " ?(\\w*bps)", ""));
        }
        else
        {
            node.UpSpeed = to_int(up);
            node.Up = up + " Mbps";
        }
    }
    if (!up_speed.empty())
    {
        node.UpSpeed = to_int(up_speed);
        if(node.Up.empty())
            node.Up = up_speed + " Mbps";
    }
    if (!down.empty())
    {
        if (down.length() > 4 && down.find("bps") == down.length() - 3)
        {
            node.Down = down;
            node.DownSpeed = to_int(regReplace(down, " ?(\\w*bps)", ""));
        }
        else
        {
            node.DownSpeed = to_int(down);
            node.Down = down + " Mbps";
        }
    }
    if (!down_speed.empty())
    {
        node.DownSpeed = to_int(down_speed);
        if(node.Down.empty())
            node.Down = down_speed + " Mbps";
    }
    if (!auth.empty())
        node.Auth = auth;
    if (!auth_str.empty())
        node.AuthStr = auth_str;
    node.OBFS = obfs;
    node.SNI = sni;
    node.Fingerprint = fingerprint;
    node.Ca = ca;
    node.CaStr = ca_str;
    node.RecvWindowConn = to_int(recv_window_conn);
    node.RecvWindow = to_int(recv_window);
    node.DisableMtuDiscovery = disable_mtu_discovery;
    node.HopInterval = to_int(hop_interval);
    if (!alpnList.empty())
        node.AlpnList = alpnList;
    else if (!alpn.empty())
        node.Alpn = alpn;
}

void hysteria2Construct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &ports, const std::string &up, const std::string &down, const std::string &password, const std::string &auth, const std::string &obfs, const std::string &obfs_password, const std::string &sni, const std::string &fingerprint, const std::string &ca, const std::string &ca_str, const std::string &cwnd, const std::string &hop_interval, const std::string &ech_enable, const std::string &ech_config, const std::string &initial_stream_receive_window, const std::string &max_stream_receive_window, const std::string &initial_connection_receive_window, const std::string &max_connection_receive_window, tribool udp, tribool tfo, tribool scv, const std::string &underlying_proxy, const std::vector<std::string> &alpnList, uint32_t obfs_min_packet_size, uint32_t obfs_max_packet_size, uint32_t udp_mtu, tribool realm_enable, const std::string &realm_server_url, const std::string &realm_token, const std::string &realm_id, const std::vector<std::string> &realm_stun_servers, const std::string &realm_sni, tribool realm_skip_cert_verify, const std::string &realm_fingerprint, const std::string &realm_certificate, const std::string &realm_private_key, const std::vector<std::string> &realm_alpn_list)
{
    commonConstruct(node, ProxyType::Hysteria2, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.TLSSecure = true; // Hysteria2 always runs over QUIC TLS
    if(!up.empty())
    {
        if(up.find("bps") != std::string::npos || up.find("Mbps") != std::string::npos || up.find("Kbps") != std::string::npos || up.find("Gbps") != std::string::npos)
        {
            node.Up = up;
            std::string speed_val = up;
            speed_val = regReplace(speed_val, " ?(\\w*bps)", "");
            node.UpSpeed = to_int(speed_val);
        }
        else
        {
            node.UpSpeed = to_int(up);
            node.Up = up;
        }
    }
    if(!down.empty())
    {
        if(down.find("bps") != std::string::npos || down.find("Mbps") != std::string::npos || down.find("Kbps") != std::string::npos || down.find("Gbps") != std::string::npos)
        {
            node.Down = down;
            std::string speed_val = down;
            speed_val = regReplace(speed_val, " ?(\\w*bps)", "");
            node.DownSpeed = to_int(speed_val);
        }
        else
        {
            node.DownSpeed = to_int(down);
            node.Down = down;
        }
    }
    node.Ports = ports;
    node.Password = password;
    node.Auth = auth;
    if(node.Password.empty() && !node.Auth.empty())
        node.Password = node.Auth;
    if(!obfs.empty() && obfs != "none")
    {
        node.OBFS = obfs;
        node.OBFSParam = obfs_password;
    }
    node.SNI = sni;
    node.Fingerprint = fingerprint;
    if(!alpnList.empty())
        node.AlpnList = alpnList;
    node.Ca = ca;
    node.CaStr = ca_str;
    node.CWND = to_int(cwnd);
    node.Hysteria2HopInterval = hop_interval;
    if(regMatch(hop_interval, R"(^\d+$)"))
        node.HopInterval = to_int(hop_interval);
    else
        node.HopInterval = 0;
    if(!ech_enable.empty())
        node.EchEnable = tribool(ech_enable);
    if(!ech_config.empty())
        node.EchConfig = ech_config;
    if(!initial_stream_receive_window.empty())
        node.InitialStreamReceiveWindow = to_int(initial_stream_receive_window);
    if(!max_stream_receive_window.empty())
        node.MaxStreamReceiveWindow = to_int(max_stream_receive_window);
    if(!initial_connection_receive_window.empty())
        node.InitialConnectionReceiveWindow = to_int(initial_connection_receive_window);
    if(!max_connection_receive_window.empty())
        node.MaxConnectionReceiveWindow = to_int(max_connection_receive_window);
    if(obfs_min_packet_size > 0)
        node.ObfsMinPacketSize = obfs_min_packet_size;
    if(obfs_max_packet_size > 0)
        node.ObfsMaxPacketSize = obfs_max_packet_size;
    if(udp_mtu > 0)
        node.UdpMTU = udp_mtu;
    if(!realm_enable.is_undef())
        node.RealmEnable = realm_enable;
    node.RealmServerURL = realm_server_url;
    node.RealmToken = realm_token;
    node.RealmID = realm_id;
    node.RealmStunServers = realm_stun_servers;
    node.RealmSNI = realm_sni;
    if(!realm_skip_cert_verify.is_undef())
        node.RealmSkipCertVerify = realm_skip_cert_verify;
    node.RealmFingerprint = realm_fingerprint;
    node.RealmCertificate = realm_certificate;
    node.RealmPrivateKey = realm_private_key;
    node.RealmALPN = realm_alpn_list;
}

void masqueConstruct(Proxy &node, const std::string &group, const std::string &remarks,  const std::string &server, const std::string &port,  const std::string &private_key, const std::string &public_key,  const std::string &ip, const std::string &ipv6,  const std::string &mtu, const std::string &network, tribool udp,  const std::string &underlying_proxy,  const tribool &remote_dns_resolve,  const StringArray &dnsservers,  const std::string &congestion_controller, const std::string &sni, const std::string &cwnd)
{
    commonConstruct(node, ProxyType::Masque, group, remarks, server, port, udp, tribool(), tribool(), tribool(), underlying_proxy);
    node.TransferProtocol = network;
    node.PrivateKey = private_key;
    node.PublicKey = public_key;
    node.IP = ip;
    node.MasqueIPv6 = ipv6;
    if(!mtu.empty())
        node.Mtu = (uint16_t)std::stoi(mtu);
    node.RemoteDnsResolve = remote_dns_resolve;
    node.DnsServers = dnsservers;
    node.CongestionController = congestion_controller;
    if(!sni.empty())
        node.SNI = sni;
    if(!cwnd.empty())
        node.CWND = to_int(cwnd);
}

void TUICConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &uuid, const std::string &password, const std::string &ip, const std::string &heartbeat_interval, const std::string &alpn, const std::string &disable_sni, const std::string &reduce_rtt, const std::string &request_timeout, const std::string &udp_relay_mode, const std::string &congestion_controller, const std::string &max_udp_relay_packet_size, const std::string &max_open_streams, const std::string &sni, const std::string &fast_open, const std::string &token, const std::string &version, tribool tfo, tribool scv, const std::string &underlying_proxy, tribool udp_over_stream, int udp_over_stream_version, const std::string &cwnd, const std::string &recv_window_conn, const std::string &recv_window, tribool disable_mtu_discovery, const std::string &max_datagram_frame_size)
{
    commonConstruct(node, ProxyType::TUIC, group, remarks, server, port, tribool(), tfo, scv, tribool(), underlying_proxy);
        node.TLSSecure = true; // TUIC always runs over QUIC TLS
        node.Password = password;
        node.UUID = uuid;
        node.IP = ip;
        node.HeartbeatInterval = heartbeat_interval;
        if(!alpn.empty())
            node.Alpn = alpn;
        node.DisableSNI= disable_sni;
        node.ReduceRTT = reduce_rtt;
        node.RequestTimeout = to_int(request_timeout);
        node.UdpRelayMode = udp_relay_mode;
        node.CongestionController = congestion_controller;
        node.MaxUdpRelayPacketSize = to_int(max_udp_relay_packet_size);
        node.MaxOpenStreams =  to_int(max_open_streams);
        node.SNI = sni;
        node.FastOpen = tribool(fast_open);
        node.Token = token;
        node.TuicVersion = to_int(version, 0);
        node.UDPOverStream = udp_over_stream;
        node.UDPOverStreamVersion = udp_over_stream_version;
        if(!cwnd.empty())
            node.CWND = to_int(cwnd);
        node.RecvWindowConn = to_int(recv_window_conn);
        node.RecvWindow = to_int(recv_window);
        node.DisableMtuDiscovery = disable_mtu_discovery;
        node.MaxDatagramFrameSize = to_int(max_datagram_frame_size);
}

void gostRelayConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, bool tls, const std::string &sni, const std::string &fingerprint, const std::string &client_fingerprint, const std::string &certificate, const std::string &certificate_key, tribool udp, tribool tfo, tribool scv, const std::string &underlying_proxy)
{
    commonConstruct(node, ProxyType::GostRelay, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.ServerName = sni;
    node.TLSSecure = tls;
    node.Username = username;
    node.Password = password;
    node.Fingerprint = fingerprint;
    node.ClientFingerprint = client_fingerprint;
    node.Certificate = certificate;
    node.CertificateKey = certificate_key;
}

void anyTLSConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &sni, const std::vector<std::string> &alpnList, const std::string &fingerprint, const std::string &idle_session_check_interval, const std::string &idle_session_timeout, const std::string &min_idle_session, tribool tfo, tribool scv, tribool tls13, const std::string &underlying_proxy, const std::string &padding_scheme, const std::string &ip_version, tribool reuse, tribool udp)
{
    commonConstruct(node, ProxyType::AnyTLS, group, remarks, server, port, tribool(), tfo, scv, tls13, underlying_proxy);
        node.TLSSecure = true; // AnyTLS always runs over TLS
        node.Password = password;
        node.SNI = sni;
        if(!alpnList.empty())
            node.AlpnList = alpnList;
        node.Fingerprint = fingerprint;
        node.IdleSessionCheckInterval = to_int(idle_session_check_interval);
        node.IdleSessionTimeout = to_int(idle_session_timeout);
        node.MinIdleSession = to_int(min_idle_session);
        if(!padding_scheme.empty())
            node.PaddingScheme = padding_scheme;
        if(!ip_version.empty())
            node.IPVersion = ip_version;
        if(!reuse.is_undef())
            node.Reuse = reuse;
        if(!udp.is_undef())
            node.UDP = udp;
}

void shadowQuicConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, const std::string &sni, const std::vector<std::string> &alpnList, const std::vector<std::string> &quic_versions, const std::string &congestion_controller, const std::string &cwnd, const std::string &bbr_profile, const std::string &recv_window_conn, const std::string &recv_window, const std::string &max_open_streams, const std::string &max_datagram_frame_size, const std::string &keep_alive_interval, tribool udp_over_stream, tribool zero_rtt, tribool disable_mtu_discovery, tribool udp, tribool tfo, tribool scv, const std::string &underlying_proxy)
{
    commonConstruct(node, ProxyType::ShadowQuic, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Username = username;
    node.Password = password;
    node.SNI = sni;
    if(!alpnList.empty())
        node.AlpnList = alpnList;
    node.QUICVersions = quic_versions;
    node.CongestionController = congestion_controller;
    if(!cwnd.empty())
        node.CWND = to_int(cwnd);
    node.BBRProfile = bbr_profile;
    node.RecvWindowConn = to_int(recv_window_conn);
    node.RecvWindow = to_int(recv_window);
    node.MaxOpenStreams = to_int(max_open_streams);
    node.MaxDatagramFrameSize = to_int(max_datagram_frame_size);
    node.KeepAliveInterval = to_int(keep_alive_interval);
    node.UDPOverStream = udp_over_stream;
    node.ZeroRTT = zero_rtt;
    node.DisableMtuDiscovery = disable_mtu_discovery;
}

void sudokuConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &key, const std::string &aead, const std::string &padding_min, const std::string &padding_max, double padding_rate, const std::string &ascii, const std::string &http_mask, const std::string &http_mask_mode, const std::string &http_mask_tls, const std::string &http_mask_host, const std::string &http_mask_multiplex, const std::string &enable_pure_downlink, const std::string &disable_http_mask, const std::string &path_root, const std::string &handshake_timeout, const std::string &custom_table, const std::vector<std::string> &custom_tables, const std::string &server_key, const std::string &udp_mode, int conns, const std::string &underlying_proxy)
{
    commonConstruct(node, ProxyType::Sudoku, group, remarks, server, port, tribool(), tribool(), tribool(), tribool(), underlying_proxy);
    node.Key = key;
    node.AEAD = aead;
    node.PaddingMin = to_int(padding_min);
    node.PaddingMax = to_int(padding_max);
    node.PaddingRate = padding_rate;
    node.TableType = ascii;
    node.ServerKey = server_key;
    node.UDPMode = udp_mode;
    node.Conns = conns;
    if(!http_mask.empty())
        node.HTTPMask = tribool(http_mask);
    if(!http_mask_mode.empty())
        node.HTTPMaskMode = http_mask_mode;
    if(!http_mask_tls.empty())
        node.HTTPMaskTLS = tribool(http_mask_tls);
    if(!http_mask_host.empty())
        node.HTTPMaskHost = http_mask_host;
    if(!http_mask_multiplex.empty())
        node.HTTPMaskMultiplex = http_mask_multiplex;
    if(!enable_pure_downlink.empty())
        node.EnablePureDownlink = tribool(enable_pure_downlink);
    if(!disable_http_mask.empty())
        node.DisableHTTPMask = tribool(disable_http_mask);
    if(!path_root.empty())
        node.PathRoot = path_root;
    if(!handshake_timeout.empty())
        node.HandshakeTimeout = to_int(handshake_timeout);
    if(!custom_table.empty())
        node.CustomTable = custom_table;
    if(!custom_tables.empty())
        node.CustomTables = custom_tables;
}

static std::string encodeHTTPHeaderMap(const YAML::Node &headers)
{
    if(!headers.IsDefined() || !headers.IsMap())
        return "";
    std::string encoded;
    for(const auto &header : headers)
    {
        const auto key = safe_as<std::string>(header.first);
        if(key.empty())
            continue;
        const auto &valueNode = header.second;
        if(valueNode.IsSequence())
        {
            for(const auto &item : valueNode)
            {
                const auto value = safe_as<std::string>(item);
                if(!encoded.empty())
                    encoded += ";";
                encoded += urlEncode(key) + "=" + urlEncode(value);
            }
            continue;
        }
        const auto value = safe_as<std::string>(valueNode);
        if(!encoded.empty())
            encoded += ";";
        encoded += urlEncode(key) + "=" + urlEncode(value);
    }
    return encoded;
}

void trusttunnelConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, const std::string &sni, const std::vector<std::string> &alpnList, const std::string &client_fingerprint, tribool health_check, tribool udp, tribool scv, tribool quic, const std::string &congestion_controller, const std::string &underlying_proxy)
{
    commonConstruct(node, ProxyType::TrustTunnel, group, remarks, server, port, udp, tribool(), scv, tribool(), underlying_proxy);
    node.Username = username;
    node.Password = password;
    if(!sni.empty())
        node.ServerName = sni;
    if(!alpnList.empty())
        node.AlpnList = alpnList;
    if(!client_fingerprint.empty())
        node.ClientFingerprint = client_fingerprint;
    node.HealthCheck = health_check;
    node.QUIC = quic;
    if(!congestion_controller.empty())
        node.CongestionController = congestion_controller;
}

void vlessConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add, const std::string &port, const std::string &type, const std::string &uuid, const std::string &net, const std::string &cipher, const std::string &flow, const std::string &mode, const std::string &path, const std::string &host, const std::string &edge, const std::string &tls, const std::string &public_key, const std::string &short_id, const std::string &fingerprint, const std::string &sni, const std::vector<std::string> &alpnList, const std::string &packet_encoding, const std::string &encryption, tribool udp, tribool tfo, tribool scv, tribool tls13, const std::string &underlying_proxy, tribool v2ray_http_upgrade, tribool v2ray_http_upgrade_fast_open, tribool packet_addr, tribool xudp, const std::string &certificate, const std::string &certificate_key, const std::string &spider_x, const std::string &client_fingerprint)
{
    commonConstruct(node, ProxyType::VLESS, group, remarks, add, port, udp, tfo, scv, tls13, underlying_proxy);
    node.UUID = uuid;
    node.SNI = sni;
    node.TransferProtocol = net.empty() ? "tcp" : type == "http" ? "http" : net;
    node.EncryptMethod = cipher;
    node.Edge = edge;
    node.Flow = flow;
    node.Encryption = encryption;
    node.FakeType = type;
    node.TLSSecure = tls == "tls" || tls == "xtls" || tls == "reality";
    if(flow == "xtls-rprx-vision" || flow.find("vision") != std::string::npos)
        node.XTLS = 2;
    node.PublicKey = public_key;
    node.ShortID = short_id;
    node.SpiderX = spider_x;
    node.Fingerprint = fingerprint;
    if(!client_fingerprint.empty())
        node.ClientFingerprint = client_fingerprint;
    else if(node.ClientFingerprint.empty())
        node.ClientFingerprint = fingerprint;
    node.AlpnList = alpnList;
    node.PacketEncoding = packet_encoding;
    node.PacketAddr = packet_addr;
    node.XUDP = xudp;
    node.TLSStr = tls;
    node.V2rayHttpUpgrade = v2ray_http_upgrade;
    node.V2rayHttpUpgradeFastOpen = v2ray_http_upgrade_fast_open;
    if(!certificate.empty()) node.Certificate = certificate;
    if(!certificate_key.empty()) node.CertificateKey = certificate_key;
    node.Host = host;
    switch (hash_(net))
    {
        case "grpc"_hash:
            node.Host = host;
            node.GRPCMode = mode.empty() ? "gun" : mode;
            node.GrpcServiceName = path.empty() ? "/" : urlEncode(urlDecode(trim(path)));
            break;
        case "xhttp"_hash:
            node.Host = trim(host);
            node.Path = path.empty() ? "/" : trim(path);
            node.GRPCMode = trim(mode);
            break;
        case "http"_hash:
        case "h2"_hash:
            node.Host = (host.empty() && !isIPv4(add) && !isIPv6(add)) ? add.data() : trim(host);
            node.Path = path.empty() ? "/" : trim(path);
            break;
        case "quic"_hash:
            node.QUICSecure = host;
            node.QUICSecret = path.empty() ? "/" : trim(path);
            break;
        case "tcp"_hash:
            node.Host = trim(host);
            node.Path = trim(path);
            break;
        case "ws"_hash:
        default:
            node.Host = trim(host);
            node.Path = trim(path);
            break;
    }
}

void mieruConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &port, const std::string &password, const std::string &host, const std::string &ports, const std::string &username, const std::string &multiplexing, const std::string &transfer_protocol, tribool udp, tribool tfo, tribool scv, tribool tls13, const std::string &underlying_proxy, const std::string &port_range, const std::string &handshake_mode, const std::string &traffic_pattern)
{
    commonConstruct(node, ProxyType::Mieru, group, remarks, host, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Host = trim(host);
    node.Password = password;
    node.Ports = ports;
    node.PortRange = port_range;
    node.HandshakeMode = handshake_mode;
    node.TransferProtocol = transfer_protocol.empty()? "TCP" : trim(transfer_protocol);
    node.Username = username;
    node.Multiplexing = multiplexing.empty() ? "MULTIPLEXING_LOW" : trim(multiplexing);
    node.TrafficPattern = traffic_pattern;
}

void naiveConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, const std::string &sni, const std::string &protocol, int insecure_concurrency, const std::string &extra_headers, uint32_t idle_timeout, uint32_t tunnel_timeout, tribool udp, tribool tfo, tribool scv, const std::string &underlying_proxy)
{
    commonConstruct(node, ProxyType::Naive, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Username = username;
    node.Password = password;
    node.SNI = sni;
    // mihomo defaults the transport to HTTPS and also accepts plain HTTP/1.1 and QUIC.
    node.NaiveProtocol = toLower(trim(protocol));
    if(node.NaiveProtocol != "http" && node.NaiveProtocol != "quic")
        node.NaiveProtocol = "https";
    node.TLSSecure = node.NaiveProtocol != "http";
    node.NaiveInsecureConcurrency = insecure_concurrency;
    node.NaiveExtraHeaders = extra_headers;
    node.NaiveIdleTimeout = idle_timeout;
    node.NaiveTunnelTimeout = tunnel_timeout;
}

void tsubasaConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, tribool udp, tribool tfo, tribool scv, const std::string &underlying_proxy)
{
    // mihomo enables UDP for tsubasa outbounds by default
    commonConstruct(node, ProxyType::Tsubasa, group, remarks, server, port, udp.is_undef() ? tribool(true) : udp, tfo, scv, tribool(), underlying_proxy);
    node.Password = password;
}

// mirrors mihomo converter.go (cbfc624): a tsubasa link only carries
// plain port numbers; parse without std::atoi, whose overflow wrap could
// admit values outside 1..65535 (mihomo uses ParseUint with bitSize 16)
static bool tsubasaParseLinkPort(const std::string &item, int &value_out)
{
    if(item.empty() || item.find_first_not_of("0123456789") != std::string::npos)
        return false;
    long value = 0;
    for(char c : item)
    {
        value = value * 10 + (c - '0');
        if(value > 65535)
            return false;
    }
    if(value < 1)
        return false;
    value_out = static_cast<int>(value);
    return true;
}

void anyTLSConstruct(
    Proxy &node,
    const std::string &group,
    const std::string &remarks,
    const std::string &server,
    const std::string &port,
    const std::string &password,
    const std::string &sni,
    tribool udp,
    tribool tfo,
    tribool scv,
    const std::string &underlying_proxy
) {
    commonConstruct(node, ProxyType::AnyTLS, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.TLSSecure = true;
    node.Password = password;
    node.SNI = sni;
}

void explodeVmess(std::string vmess, Proxy &node)
{
    std::string version, ps, add, port, type, id, aid, net, path, host, tls, sni;
    std::string fingerprint, client_fingerprint, alpn, ip_version, packet_encoding;
    std::string ech_config, skip_cert_verify_str, udp_str, tfo_str, authenticated_length_str, global_padding_str, ech_enable_str;
    tribool v2ray_http_upgrade;
    Document jsondata;
    std::vector<std::string> vArray;

    if(regMatch(vmess, "vmess://([A-Za-z0-9-_]+)\\?(.*)")) //shadowrocket style link
    {
        explodeShadowrocket(vmess, node);
        return;
    }
    else if(regMatch(vmess, "vmess://(.*?)@(.*)"))
    {
        explodeStdVMess(vmess, node);
        return;
    }
    else if(regMatch(vmess, "vmess1://(.*?)\\?(.*)")) //kitsunebi style link
    {
        explodeKitsunebi(vmess, node);
        return;
    }
    vmess = urlSafeBase64Decode(regReplace(vmess, "(vmess|vmess1)://", ""));
    if(regMatch(vmess, "(.*?) = (.*)"))
    {
        explodeQuan(vmess, node);
        return;
    }
    jsondata.Parse(vmess.data());
    if(jsondata.HasParseError() || !jsondata.IsObject())
        return;

    version = "1"; //link without version will treat as version 1
    GetMember(jsondata, "v", version); //try to get version

    GetMember(jsondata, "ps", ps);
    GetMember(jsondata, "add", add);
    port = GetMember(jsondata, "port");
    if(port == "0")
        return;
    GetMember(jsondata, "type", type);
    GetMember(jsondata, "id", id);
    GetMember(jsondata, "aid", aid);
    GetMember(jsondata, "net", net);
    if(net == "httpupgrade") // v2rayN encodes HTTPUpgrade in "net"
    {
        net = "ws";
        v2ray_http_upgrade = tribool(true);
    }
    GetMember(jsondata, "tls", tls);

    GetMember(jsondata, "host", host);
    GetMember(jsondata, "sni", sni);
    // Extended parameters
    GetMember(jsondata, "fp", fingerprint);
    if(fingerprint.empty())
        GetMember(jsondata, "fingerprint", fingerprint);
    GetMember(jsondata, "client-fingerprint", client_fingerprint);
    if(client_fingerprint.empty())
        GetMember(jsondata, "clientFingerprint", client_fingerprint);
    // skip-cert-verify / allowInsecure
    GetMember(jsondata, "skip-cert-verify", skip_cert_verify_str);
    if(skip_cert_verify_str.empty())
        GetMember(jsondata, "allowInsecure", skip_cert_verify_str);
    GetMember(jsondata, "alpn", alpn);
    GetMember(jsondata, "ip-version", ip_version);
    if(ip_version.empty())
        GetMember(jsondata, "ipVersion", ip_version);
    GetMember(jsondata, "packet-encoding", packet_encoding);
    if(packet_encoding.empty())
        GetMember(jsondata, "packetEncoding", packet_encoding);
    // Boolean flags
    GetMember(jsondata, "udp", udp_str);
    GetMember(jsondata, "tfo", tfo_str);
    GetMember(jsondata, "authenticated-length", authenticated_length_str);
    if(authenticated_length_str.empty())
        GetMember(jsondata, "authenticatedLength", authenticated_length_str);
    GetMember(jsondata, "global-padding", global_padding_str);
    if(global_padding_str.empty())
        GetMember(jsondata, "globalPadding", global_padding_str);
    // ECH
    GetMember(jsondata, "ech-enable", ech_enable_str);
    if(ech_enable_str.empty())
        GetMember(jsondata, "echEnable", ech_enable_str);
    GetMember(jsondata, "ech-config", ech_config);
    if(ech_config.empty())
        GetMember(jsondata, "echConfig", ech_config);
    switch(to_int(version))
    {
    case 1:
        if(!host.empty())
        {
            vArray = split(host, ";");
            if(vArray.size() == 2)
            {
                host = vArray[0];
                path = vArray[1];
            }
        }
        break;
    case 2:
        path = GetMember(jsondata, "path");
        break;
    }
    add = trim(add);
    // Parse alpn list (comma separated inside the JSON string)
    std::vector<std::string> alpnList;
    if(!alpn.empty())
    {
        auto alpn_parts = split(alpn, ",");
        for(const auto &part : alpn_parts)
        {
            std::string value = trim(part);
            if(!value.empty())
                alpnList.push_back(value);
        }
    }
    // Convert string booleans to tribool
    tribool udp = udp_str == "true" || udp_str == "1" ? tribool(true) : (udp_str == "false" || udp_str == "0" ? tribool(false) : tribool());
    tribool tfo = tfo_str == "true" || tfo_str == "1" ? tribool(true) : (tfo_str == "false" || tfo_str == "0" ? tribool(false) : tribool());
    tribool scv = skip_cert_verify_str == "true" || skip_cert_verify_str == "1" ? tribool(true) : (skip_cert_verify_str == "false" || skip_cert_verify_str == "0" ? tribool(false) : tribool());
    tribool auth_len = authenticated_length_str == "true" || authenticated_length_str == "1" ? tribool(true) : (authenticated_length_str == "false" || authenticated_length_str == "0" ? tribool(false) : tribool());
    tribool glob_pad = global_padding_str == "true" || global_padding_str == "1" ? tribool(true) : (global_padding_str == "false" || global_padding_str == "0" ? tribool(false) : tribool());
    tribool ech_enable = ech_enable_str == "true" || ech_enable_str == "1" ? tribool(true) : (ech_enable_str == "false" || ech_enable_str == "0" ? tribool(false) : tribool());
    if(!ip_version.empty())
        node.IPVersion = ip_version;
    if(!packet_encoding.empty())
        node.PacketEncoding = packet_encoding;
    if(!auth_len.is_undef())
        node.AuthenticatedLength = auth_len;
    if(!glob_pad.is_undef())
        node.GlobalPadding = glob_pad;
    if(!ech_enable.is_undef())
        node.EchEnable = ech_enable;
    if(!ech_config.empty())
        node.EchConfig = ech_config;

    vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, add, port, type, id, aid, net, "auto", path, host, "", tls, sni, alpnList, udp, tfo, scv, tribool(), "", fingerprint, client_fingerprint, v2ray_http_upgrade);
}

void explodeVmessConf(std::string content, std::vector<Proxy> &nodes)
{
    Document json;
    rapidjson::Value nodejson, settings;
    std::string group, ps, add, port, type, id, aid, net, path, host, edge, tls, cipher, subid, sni;
    tribool udp, tfo, scv;
    int configType;
    uint32_t index = nodes.size();
    std::map<std::string, std::string> subdata;
    std::map<std::string, std::string>::iterator iter;
    std::string streamset = "streamSettings", tcpset = "tcpSettings", wsset = "wsSettings";
    regGetMatch(content, "((?i)streamsettings)", 2, 0, &streamset);
    regGetMatch(content, "((?i)tcpsettings)", 2, 0, &tcpset);
    regGetMatch(content, "((?i)wssettings)", 2, 0, &wsset);

    json.Parse(content.data());
    if(json.HasParseError() || !json.IsObject())
        return;
    try
    {
        if(json.HasMember("outbounds")) //single config
        {
            if(json["outbounds"].Size() > 0 && json["outbounds"][0].HasMember("settings") && json["outbounds"][0]["settings"].HasMember("vnext") && json["outbounds"][0]["settings"]["vnext"].Size() > 0)
            {
                Proxy node;
                nodejson = json["outbounds"][0];
                add = GetMember(nodejson["settings"]["vnext"][0], "address");
                port = GetMember(nodejson["settings"]["vnext"][0], "port");
                if(port == "0")
                    return;
                if(nodejson["settings"]["vnext"][0]["users"].Size())
                {
                    id = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "id");
                    aid = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "alterId");
                    cipher = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "security");
                }
                if(nodejson.HasMember(streamset.data()))
                {
                    net = GetMember(nodejson[streamset.data()], "network");
                    tls = GetMember(nodejson[streamset.data()], "security");
                    if(net == "ws")
                    {
                        if(nodejson[streamset.data()].HasMember(wsset.data()))
                            settings = nodejson[streamset.data()][wsset.data()];
                        else
                            settings.RemoveAllMembers();
                        path = GetMember(settings, "path");
                        if(settings.HasMember("headers"))
                        {
                            host = GetMember(settings["headers"], "Host");
                            edge = GetMember(settings["headers"], "Edge");
                        }
                    }
                    if(nodejson[streamset.data()].HasMember(tcpset.data()))
                        settings = nodejson[streamset.data()][tcpset.data()];
                    else
                        settings.RemoveAllMembers();
                    if(settings.IsObject() && settings.HasMember("header"))
                    {
                        type = GetMember(settings["header"], "type");
                        if(type == "http")
                        {
                            if(settings["header"].HasMember("request"))
                            {
                                if(settings["header"]["request"].HasMember("path") && settings["header"]["request"]["path"].Size())
                                    settings["header"]["request"]["path"][0] >> path;
                                if(settings["header"]["request"].HasMember("headers"))
                                {
                                    host = GetMember(settings["header"]["request"]["headers"], "Host");
                                    edge = GetMember(settings["header"]["request"]["headers"], "Edge");
                                }
                            }
                        }
                    }
                }
                vmessConstruct(node, V2RAY_DEFAULT_GROUP, add + ":" + port, add, port, type, id, aid, net, cipher, path, host, edge, tls, "", std::vector<std::string>{}, udp, tfo, scv);
                nodes.emplace_back(std::move(node));
            }
            return;
        }
    }
    catch(std::exception & e)
    {
        //writeLog(0, "VMessConf parser throws an error. Leaving...", LOG_LEVEL_WARNING);
        //return;
        //ignore
        throw;
    }
    //read all subscribe remark as group name
    for(uint32_t i = 0; i < json["subItem"].Size(); i++)
        subdata.insert(std::pair<std::string, std::string>(json["subItem"][i]["id"].GetString(), json["subItem"][i]["remarks"].GetString()));

    for(uint32_t i = 0; i < json["vmess"].Size(); i++)
    {
        Proxy node;
        if(json["vmess"][i]["address"].IsNull() || json["vmess"][i]["port"].IsNull() || json["vmess"][i]["id"].IsNull())
            continue;

        //common info
        json["vmess"][i]["remarks"] >> ps;
        json["vmess"][i]["address"] >> add;
        port = GetMember(json["vmess"][i], "port");
        if(port == "0")
            continue;
        json["vmess"][i]["subid"] >> subid;

        if(!subid.empty())
        {
            iter = subdata.find(subid);
            if(iter != subdata.end())
                group = iter->second;
        }
        if(ps.empty())
            ps = add + ":" + port;

        scv = GetMember(json["vmess"][i], "allowInsecure");
        json["vmess"][i]["configType"] >> configType;
        switch(configType)
        {
        case 1: //vmess config
            json["vmess"][i]["headerType"] >> type;
            json["vmess"][i]["id"] >> id;
            json["vmess"][i]["alterId"] >> aid;
            json["vmess"][i]["network"] >> net;
            json["vmess"][i]["path"] >> path;
            json["vmess"][i]["requestHost"] >> host;
            json["vmess"][i]["streamSecurity"] >> tls;
            json["vmess"][i]["security"] >> cipher;
            json["vmess"][i]["sni"] >> sni;
            vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, add, port, type, id, aid, net, cipher, path, host, "", tls, sni, std::vector<std::string>{}, udp, tfo, scv);
            break;
        case 3: //ss config
            json["vmess"][i]["id"] >> id;
            json["vmess"][i]["security"] >> cipher;
            ssConstruct(node, SS_DEFAULT_GROUP, ps, add, port, id, cipher, "", "", udp, tfo, scv);
            break;
        case 4: //socks config
            socksConstruct(node, SOCKS_DEFAULT_GROUP, ps, add, port, "", "", udp, tfo, scv);
            break;
        default:
            continue;
        }
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSS(std::string ss, Proxy &node)
{
    std::string ps, password, method, server, port, plugins, plugin, pluginopts, addition, group = SS_DEFAULT_GROUP, secret;
    std::string ip_version, client_fingerprint;
    tribool udp, tfo, scv, udp_over_tcp;
    int udp_over_tcp_version = 0;
    //std::vector<std::string> args, secret;
    ss = replaceAllDistinct(ss.substr(5), "/?", "?");
    if(strFind(ss, "#"))
    {
        auto sspos = ss.find('#');
        ps = urlDecode(ss.substr(sspos + 1));
        ss.erase(sspos);
    }

    if(strFind(ss, "?"))
    {
        addition = ss.substr(ss.find('?') + 1);
        plugins = urlDecode(getUrlArg(addition, "plugin"));
        if(!plugins.empty())
        {
            auto pluginpos = plugins.find(';');
            if(pluginpos == std::string::npos)
            {
                plugin = plugins;
                pluginopts.clear();
            }
            else
            {
                plugin = plugins.substr(0, pluginpos);
                pluginopts = plugins.substr(pluginpos + 1);
            }
        }
        group = getUrlArg(addition, "group");
        if(!group.empty())
            group = urlSafeBase64Decode(group);
        udp = tribool(getUrlArg(addition, "udp"));
        tfo = tribool(getUrlArg(addition, "tfo"));
        scv = tribool(getUrlArg(addition, "insecure"));
        if(scv.is_undef())
            scv = tribool(getUrlArg(addition, "allowInsecure"));
        udp_over_tcp = tribool(getUrlArg(addition, "udp-over-tcp"));
        if(udp_over_tcp.is_undef())
            udp_over_tcp = tribool(getUrlArg(addition, "uot"));
        udp_over_tcp_version = to_int(getUrlArg(addition, "udp-over-tcp-version"), 0);
        ip_version = getUrlArg(addition, "ip-version");
        client_fingerprint = getUrlArg(addition, "client-fingerprint");
        ss.erase(ss.find('?'));
    }
    if(strFind(ss, "@"))
    {
        if(regGetMatch(ss, "(\\S+?)@(\\S+):(\\d+)", 4, 0, &secret, &server, &port))
            return;
        std::string decoded_secret = urlSafeBase64Decode(secret);
        if(regGetMatch(decoded_secret, "(\\S+?):(\\S+)", 3, 0, &method, &password) != 0)
        {
            if(regGetMatch(secret, "(\\S+?):(\\S+)", 3, 0, &method, &password) != 0)
                return;
            method = urlDecode(method);
            password = urlDecode(password);
        }
    }
    else
    {
        if(regGetMatch(urlSafeBase64Decode(ss), "(\\S+?):(\\S+)@(\\S+):(\\d+)", 5, 0, &method, &password, &server, &port))
            return;
    }
    if(port == "0")
        return;
    if(ps.empty())
        ps = server + ":" + port;

    ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts, udp, tfo, scv, udp_over_tcp, "", client_fingerprint, udp_over_tcp_version);
    if(!ip_version.empty())
        node.IPVersion = ip_version;
}

void explodeSSD(std::string link, std::vector<Proxy> &nodes)
{
    Document jsondata;
    uint32_t index = nodes.size(), listType = 0, listCount = 0;
    std::string group, port, method, password, server, remarks;
    std::string plugin, pluginopts;
    std::map<uint32_t, std::string> node_map;

    link = urlSafeBase64Decode(link.substr(6));
    jsondata.Parse(link.c_str());
    if(jsondata.HasParseError() || !jsondata.IsObject())
        return;
    if(!jsondata.HasMember("servers"))
        return;
    GetMember(jsondata, "airport", group);

    if(jsondata["servers"].IsArray())
    {
        listType = 0;
        listCount = jsondata["servers"].Size();
    }
    else if(jsondata["servers"].IsObject())
    {
        listType = 1;
        listCount = jsondata["servers"].MemberCount();
        uint32_t node_index = 0;
        for(rapidjson::Value::MemberIterator iter = jsondata["servers"].MemberBegin(); iter != jsondata["servers"].MemberEnd(); iter++)
        {
            node_map.emplace(node_index, iter->name.GetString());
            node_index++;
        }
    }
    else
        return;

    rapidjson::Value singlenode;
    for(uint32_t i = 0; i < listCount; i++)
    {
        //get default info
        port = GetMember(jsondata, "port");
        method = GetMember(jsondata, "encryption");
        password = GetMember(jsondata, "password");
        plugin = GetMember(jsondata, "plugin");
        pluginopts = GetMember(jsondata, "plugin_options");

        //get server-specific info
        switch(listType)
        {
        case 0:
            singlenode = jsondata["servers"][i];
            break;
        case 1:
            singlenode = jsondata["servers"].FindMember(node_map[i].data())->value;
            break;
        default:
            continue;
        }
        singlenode["server"] >> server;
        GetMember(singlenode, "remarks", remarks);
        GetMember(singlenode, "port", port);
        GetMember(singlenode, "encryption", method);
        GetMember(singlenode, "password", password);
        GetMember(singlenode, "plugin", plugin);
        GetMember(singlenode, "plugin_options", pluginopts);

        if(port == "0")
            continue;

        Proxy node;
        ssConstruct(node, group, remarks, server, port, password, method, plugin, pluginopts);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSSAndroid(std::string ss, std::vector<Proxy> &nodes)
{
    std::string ps, password, method, server, port, group = SS_DEFAULT_GROUP;
    std::string plugin, pluginopts;

    Document json;
    auto index = nodes.size();
    //first add some extra data before parsing
    ss = "{\"nodes\":" + ss + "}";
    json.Parse(ss.data());
    if(json.HasParseError() || !json.IsObject())
        return;

    for(uint32_t i = 0; i < json["nodes"].Size(); i++)
    {
        Proxy node;
        server = GetMember(json["nodes"][i], "server");
        if(server.empty())
            continue;
        ps = GetMember(json["nodes"][i], "remarks");
        port = GetMember(json["nodes"][i], "server_port");
        if(port == "0")
            continue;
        if(ps.empty())
            ps = server + ":" + port;
        password = GetMember(json["nodes"][i], "password");
        method = GetMember(json["nodes"][i], "method");
        plugin = GetMember(json["nodes"][i], "plugin");
        pluginopts = GetMember(json["nodes"][i], "plugin_opts");

        ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSSConf(std::string content, std::vector<Proxy> &nodes)
{
    Document json;
    std::string ps, password, method, server, port, plugin, pluginopts, group = SS_DEFAULT_GROUP;
    auto index = nodes.size();

    json.Parse(content.data());
    if(json.HasParseError() || !json.IsObject())
        return;
    const char *section = json.HasMember("version") && json.HasMember("servers") ? "servers" : "configs";
    if(!json.HasMember(section))
        return;
    GetMember(json, "remarks", group);

    for(uint32_t i = 0; i < json[section].Size(); i++)
    {
        Proxy node;
        ps = GetMember(json[section][i], "remarks");
        port = GetMember(json[section][i], "server_port");
        if(port == "0")
            continue;
        if(ps.empty())
            ps = server + ":" + port;

        password = GetMember(json[section][i], "password");
        method = GetMember(json[section][i], "method");
        server = GetMember(json[section][i], "server");
        plugin = GetMember(json[section][i], "plugin");
        pluginopts = GetMember(json[section][i], "plugin_opts");

        node.Id = index;
        ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts);
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSSR(std::string ssr, Proxy &node)
{
    std::string strobfs;
    std::string remarks, group, server, port, method, password, protocol, protoparam, obfs, obfsparam;
    ssr = replaceAllDistinct(ssr.substr(6), "\r", "");
    ssr = urlSafeBase64Decode(ssr);
    if(strFind(ssr, "/?"))
    {
        strobfs = ssr.substr(ssr.find("/?") + 2);
        ssr = ssr.substr(0, ssr.find("/?"));
        group = urlSafeBase64Decode(getUrlArg(strobfs, "group"));
        remarks = urlSafeBase64Decode(getUrlArg(strobfs, "remarks"));
        obfsparam = regReplace(urlSafeBase64Decode(getUrlArg(strobfs, "obfsparam")), "\\s", "");
        protoparam = regReplace(urlSafeBase64Decode(getUrlArg(strobfs, "protoparam")), "\\s", "");
    }

    if(regGetMatch(ssr, "(\\S+):(\\d+?):(\\S+?):(\\S+?):(\\S+?):(\\S+)", 7, 0, &server, &port, &protocol, &method, &obfs, &password))
        return;
    password = urlSafeBase64Decode(password);
    if(port == "0")
        return;

    if(group.empty())
        group = SSR_DEFAULT_GROUP;
    if(remarks.empty())
        remarks = server + ":" + port;

    if(find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() && (obfs.empty() || obfs == "plain") && (protocol.empty() || protocol == "origin"))
    {
        ssConstruct(node, group, remarks, server, port, password, method, "", "");
    }
    else
    {
        ssrConstruct(node, group, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
    }
}

void explodeSSRConf(std::string content, std::vector<Proxy> &nodes)
{
    Document json;
    std::string remarks, group, server, port, method, password, protocol, protoparam, obfs, obfsparam, plugin, pluginopts;
    auto index = nodes.size();

    json.Parse(content.data());
    if(json.HasParseError() || !json.IsObject())
        return;

    if(json.HasMember("local_port") && json.HasMember("local_address")) //single libev config
    {
        Proxy node;
        server = GetMember(json, "server");
        port = GetMember(json, "server_port");
        remarks = server + ":" + port;
        method = GetMember(json, "method");
        obfs = GetMember(json, "obfs");
        protocol = GetMember(json, "protocol");
        if(find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() && (obfs.empty() || obfs == "plain") && (protocol.empty() || protocol == "origin"))
        {
            plugin = GetMember(json, "plugin");
            pluginopts = GetMember(json, "plugin_opts");
            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts);
        }
        else
        {
            protoparam = GetMember(json, "protocol_param");
            obfsparam = GetMember(json, "obfs_param");
            ssrConstruct(node, SSR_DEFAULT_GROUP, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
        }
        nodes.emplace_back(std::move(node));
        return;
    }

    for(uint32_t i = 0; i < json["configs"].Size(); i++)
    {
        Proxy node;
        group = GetMember(json["configs"][i], "group");
        if(group.empty())
            group = SSR_DEFAULT_GROUP;
        remarks = GetMember(json["configs"][i], "remarks");
        server = GetMember(json["configs"][i], "server");
        port = GetMember(json["configs"][i], "server_port");
        if(port == "0")
            continue;
        if(remarks.empty())
            remarks = server + ":" + port;

        password = GetMember(json["configs"][i], "password");
        method = GetMember(json["configs"][i], "method");

        protocol = GetMember(json["configs"][i], "protocol");
        protoparam = GetMember(json["configs"][i], "protocolparam");
        obfs = GetMember(json["configs"][i], "obfs");
        obfsparam = GetMember(json["configs"][i], "obfsparam");

        ssrConstruct(node, group, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSocks(std::string link, Proxy &node)
{
    std::string group, remarks, server, port, username, password;
    if(strFind(link, "socks://")) //v2rayn socks link: socks://base64(user:pass)@host:port
    {
        if(strFind(link, "#"))
        {
            auto pos = link.find('#');
            remarks = urlDecode(link.substr(pos + 1));
            link.erase(pos);
        }
        link = link.substr(8);
        std::string userinfo_raw, hostport = link;
        auto at_pos = link.rfind('@');
        if(at_pos != std::string::npos)
        {
            userinfo_raw = link.substr(0, at_pos);
            hostport = link.substr(at_pos + 1);
        }
        else
        {
            // legacy form: the whole user:pass@host:port is base64-encoded
            auto decoded = urlSafeBase64Decode(link);
            at_pos = decoded.rfind('@');
            if(at_pos != std::string::npos)
            {
                userinfo_raw = decoded.substr(0, at_pos);
                hostport = decoded.substr(at_pos + 1);
            }
            else
                hostport = decoded;
        }
        if(!userinfo_raw.empty())
        {
            // the userinfo is base64(user:pass) unless it already carries a ':'
            std::string userinfo = userinfo_raw.find(':') == std::string::npos
                ? urlSafeBase64Decode(userinfo_raw) : userinfo_raw;
            auto colon = userinfo.find(':');
            if(colon == std::string::npos)
                return;
            username = userinfo.substr(0, colon);
            password = userinfo.substr(colon + 1);
        }
        auto colon = hostport.rfind(':');
        if(colon == std::string::npos)
            return;
        server = hostport.substr(0, colon);
        port = hostport.substr(colon + 1);
    }
    else if(strFind(link, "https://t.me/socks") || strFind(link, "tg://socks")) //telegram style socks link
    {
        server = getUrlArg(link, "server");
        port = getUrlArg(link, "port");
        username = urlDecode(getUrlArg(link, "user"));
        password = urlDecode(getUrlArg(link, "pass"));
        remarks = urlDecode(getUrlArg(link, "remarks"));
        group = urlDecode(getUrlArg(link, "group"));
    }
    if(group.empty())
        group = SOCKS_DEFAULT_GROUP;
    if(remarks.empty())
        remarks = server + ":" + port;
    if(port == "0")
        return;

    socksConstruct(node, group, remarks, server, port, username, password);
}

void explodeHTTP(const std::string &link, Proxy &node)
{
    std::string group, remarks, server, port, username, password;
    server = getUrlArg(link, "server");
    port = getUrlArg(link, "port");
    username = urlDecode(getUrlArg(link, "user"));
    password = urlDecode(getUrlArg(link, "pass"));
    remarks = urlDecode(getUrlArg(link, "remarks"));
    group = urlDecode(getUrlArg(link, "group"));

    if(group.empty())
        group = HTTP_DEFAULT_GROUP;
    if(remarks.empty())
        remarks = server + ":" + port;
    if(port == "0")
        return;

    httpConstruct(node, group, remarks, server, port, username, password, strFind(link, "/https"));
}

void explodeHTTPSub(std::string link, Proxy &node)
{
    std::string group, remarks, server, port, username, password;
    std::string addition;
    bool tls = strFind(link, "https://");
    auto pos = link.find('?');
    if(pos != std::string::npos)
    {
        addition = link.substr(pos + 1);
        link.erase(pos);
        remarks = urlDecode(getUrlArg(addition, "remarks"));
        group = urlDecode(getUrlArg(addition, "group"));
    }
    link.erase(0, link.find("://") + 3);
    link = urlSafeBase64Decode(link);
    if(strFind(link, "@"))
    {
        if(regGetMatch(link, "(.*?):(.*?)@(.*):(.*)", 5, 0, &username, &password, &server, &port))
            return;
    }
    else
    {
        if(regGetMatch(link, "(.*):(.*)", 3, 0, &server, &port))
            return;
    }

    if(group.empty())
        group = HTTP_DEFAULT_GROUP;
    if(remarks.empty())
        remarks = server + ":" + port;
    if(port == "0")
        return;

    httpConstruct(node, group, remarks, server, port, username, password, tls);
}

void explodeTrojan(std::string trojan, Proxy &node)
{
    std::string server, port, psk, addition, group, remark, host, path, network, fp, sni;
    tribool udp, tfo, scv, v2ray_http_upgrade;
    if (startsWith(trojan, "trojan://"))
        trojan.erase(0, 9);
    if (startsWith(trojan, "trojan-go://"))
        trojan.erase(0, 12);
    string_size pos = trojan.rfind('#');
    if(pos != std::string::npos)
    {
        remark = urlDecode(trojan.substr(pos + 1));
        trojan.erase(pos);
    }
    pos = trojan.find('?');
    if(pos != std::string::npos)
    {
        addition = trojan.substr(pos + 1);
        trojan.erase(pos);
    }
    if(regGetMatch(trojan, "(.*?)@(.*):(.*)", 4, 0, &psk, &server, &port))
        return;
    if(port == "0")
        return;
    host = urlDecode(getUrlArg(addition, "sni"));
    sni = urlDecode(getUrlArg(addition, "sni"));
    std::string tempHost = urlDecode(getUrlArg(addition, "host"));
    if(!tempHost.empty())
        host = tempHost;
    if(host.empty())
        host = sni;
    if(host.empty())
        host = urlDecode(getUrlArg(addition, "peer"));
    udp = getUrlArg(addition, "udp");
    tfo = getUrlArg(addition, "tfo");
    scv = getUrlArg(addition, "allowInsecure");
    group = urlDecode(getUrlArg(addition, "group"));
    if(getUrlArg(addition, "ws") == "1")
    {
        path = getUrlArg(addition, "wspath");
        network = "ws";
    }
    // support the trojan link format used by v2ryaN and X-ui.
    // format: trojan://{password}@{server}:{port}?type=ws&security=tls&path={path (urlencoded)}&sni={host}#{name}
    else if(getUrlArg(addition, "type") == "ws")
    {
        path = getUrlArg(addition, "path");
        if(path.substr(0, 3) == "%2F")
            path = urlDecode(path);
        network = "ws";
    }
    else if(getUrlArg(addition, "type") == "httpupgrade")
    {
        path = getUrlArg(addition, "path");
        if(path.substr(0, 3) == "%2F")
            path = urlDecode(path);
        network = "ws";
        v2ray_http_upgrade = tribool(true);
    }
    else if(getUrlArg(addition, "type") == "grpc")
    {
        path = getUrlArg(addition, "serviceName");
        if(path.empty())
            path = getUrlArg(addition, "path");
        network = "grpc";
    }
    fp = getUrlArg(addition, "fp");
    if(fp.empty())
        fp = getUrlArg(addition, "client-fingerprint");
    if(!fp.empty())
        node.ClientFingerprint = fp;
    std::string fingerprint = getUrlArg(addition, "fingerprint");
    if(!fingerprint.empty())
        node.Fingerprint = fingerprint;
    std::string flow = getUrlArg(addition, "flow");
    if(!flow.empty())
        node.Flow = flow;
    if(remark.empty())
        remark = server + ":" + port;
    if(group.empty())
        group = TROJAN_DEFAULT_GROUP;
    std::string alpn = urlDecode(getUrlArg(addition, "alpn"));
    std::vector<std::string> alpnList;
    if(!alpn.empty())
    {
        string_size pos = 0, next_pos = 0;
        while((next_pos = alpn.find(',', pos)) != std::string::npos)
        {
            std::string value = trim(alpn.substr(pos, next_pos - pos));
            if(!value.empty())
                alpnList.push_back(value);
            pos = next_pos + 1;
        }
        std::string value = trim(alpn.substr(pos));
        if(!value.empty())
            alpnList.push_back(value);
    }

    trojanConstruct(node, group, remark, server, port, psk, network, host, path, fp, sni, alpnList, true, udp, tfo, scv, tribool(), "", v2ray_http_upgrade);
}

void explodeWireguard(std::string wg, Proxy &node)
{
    if(startsWith(wg, "wg://"))
        wg = regReplace(wg, "wg://", "wireguard://");
    if(startsWith(wg, "wireguard://"))
        explodeStdWireguard(wg, node);
}

void explodeOpenVPN(std::string openvpn, Proxy &node)
{
    if(startsWith(openvpn, "openvpn://"))
        explodeStdOpenVPN(openvpn, node);
}

void explodeHysteria(std::string hysteria, Proxy &node)
{
    hysteria = regReplace(hysteria, "(hysteria|hy)://", "hysteria://");
    if(regMatch(hysteria, "hysteria://(.*?)[:](.*)"))
    {
        explodeStdHysteria(hysteria, node);
        return;
    }
}

void explodeTUIC(std::string TUIC, Proxy &node)
{
    TUIC = regReplace(TUIC, "(tuic)://", "tuic://");
    TUIC = regReplace(TUIC, "/\\?", "?", true, false);
    if(regMatch(TUIC, "tuic://(.*?)[:](.*)"))
    {
        explodeStdTUIC(TUIC, node);
        return;
    }
}

void explodeMasque(std::string masque, Proxy &node)
{
    masque = regReplace(masque, "(masque)://", "masque://");
    masque = regReplace(masque, "/\\?", "?", true, false);
    if(regMatch(masque, "masque://(.*?)[:](.*)"))
    {
        explodeStdMasque(masque, node);
        return;
    }
}

void explodeMierus(std::string mierus, Proxy &node)
{
    // Accept both official mierus:// simple links and legacy/standard mieru:// inputs.
    mierus = regReplace(mierus, "/\\?", "?", true, false);
    if(strFind(mierus, "mierus://"))
    {
        if(regMatch(mierus, "mierus://(.*?)@(.*)"))
        {
            explodeStdMieru(mierus.substr(9), node);
        }
        else
        {
            mierus = urlSafeBase64Decode(mierus.substr(9));
            explodeStdMieru(mierus, node);
        }
    }
    else if(strFind(mierus, "mieru://"))
    {
        if(regMatch(mierus, "mieru://(.*?)@(.*)"))
        {
            explodeStdMieru(mierus.substr(8), node);
        }
        else
        {
            mierus = urlSafeBase64Decode(mierus.substr(8));
            explodeStdMieru(mierus, node);
        }
    }
}

void explodeNaive(std::string naive, Proxy &node)
{
    if(startsWith(naive, "naive+https://") || startsWith(naive, "naive+http://") || startsWith(naive, "naive+quic://"))
        explodeStdNaive(naive, node);
}

void explodeTsubasa(std::string tsubasa, Proxy &node)
{
    if(startsWith(tsubasa, "tsubasa://"))
        explodeStdTsubasa(tsubasa, node);
}

void explodeQuan(const std::string &quan, Proxy &node)
{
    std::string strTemp, itemName, itemVal;
    std::string group = V2RAY_DEFAULT_GROUP, ps, add, port, cipher, type = "none", id, aid = "0", net = "tcp", path, host, edge, tls;
    string_array configs, vArray, headers;
    strTemp = regReplace(quan, "(.*?) = (.*)", "$1,$2");
    configs = split(strTemp, ",");

    if(configs[1] == "vmess")
    {
        if(configs.size() < 6)
            return;
        ps = trim(configs[0]);
        add = trim(configs[2]);
        port = trim(configs[3]);
        if(port == "0")
            return;
        cipher = trim(configs[4]);
        id = trim(replaceAllDistinct(configs[5], "\"", ""));

        //read link
        for(uint32_t i = 6; i < configs.size(); i++)
        {
            vArray = split(configs[i], "=");
            if(vArray.size() < 2)
                continue;
            itemName = trim(vArray[0]);
            itemVal = trim(vArray[1]);
            switch(hash_(itemName))
            {
            case "group"_hash:
                group = itemVal;
                break;
            case "over-tls"_hash:
                tls = itemVal == "true" ? "tls" : "";
                break;
            case "tls-host"_hash:
                host = itemVal;
                break;
            case "obfs-path"_hash:
                path = replaceAllDistinct(itemVal, "\"", "");
                break;
            case "obfs-header"_hash:
                headers = split(replaceAllDistinct(replaceAllDistinct(itemVal, "\"", ""), "[Rr][Nn]", "|"), "|");
                for(std::string &x : headers)
                {
                    if(regFind(x, "(?i)Host: "))
                        host = x.substr(6);
                    else if(regFind(x, "(?i)Edge: "))
                        edge = x.substr(6);
                }
                break;
            case "obfs"_hash:
                if(itemVal == "ws")
                    net = "ws";
                break;
            default:
                continue;
            }
        }
        if(path.empty())
            path = "/";

        vmessConstruct(node, group, ps, add, port, type, id, aid, net, cipher, path, host, edge, tls, "", std::vector<std::string>{});
    }
}

void explodeNetch(std::string netch, Proxy &node)
{
    Document json;
    std::string type, group, remark, address, port, username, password, method, plugin, pluginopts;
    std::string protocol, protoparam, obfs, obfsparam, id, aid, transprot, faketype, host, edge, path, tls, sni, fp;
    tribool udp, tfo, scv;
    netch = urlSafeBase64Decode(netch.substr(8));

    json.Parse(netch.data());
    if(json.HasParseError() || !json.IsObject())
        return;
    type = GetMember(json, "Type");
    group = GetMember(json, "Group");
    remark = GetMember(json, "Remark");
    address = GetMember(json, "Hostname");
    udp = GetMember(json, "EnableUDP");
    tfo = GetMember(json, "EnableTFO");
    scv = GetMember(json, "AllowInsecure");
    port = GetMember(json, "Port");
    fp = GetMember(json, "FingerPrint");
    if(port == "0")
        return;
    method = GetMember(json, "EncryptMethod");
    password = GetMember(json, "Password");
    if(remark.empty())
        remark = address + ":" + port;
    switch(hash_(type))
    {
    case "SS"_hash:
        plugin = GetMember(json, "Plugin");
        pluginopts = GetMember(json, "PluginOption");
        if(group.empty())
            group = SS_DEFAULT_GROUP;
        ssConstruct(node, group, remark, address, port, password, method, plugin, pluginopts, udp, tfo, scv);
        break;
    case "SSR"_hash:
        protocol = GetMember(json, "Protocol");
        obfs = GetMember(json, "OBFS");
        if(find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() && (obfs.empty() || obfs == "plain") && (protocol.empty() || protocol == "origin"))
        {
            plugin = GetMember(json, "Plugin");
            pluginopts = GetMember(json, "PluginOption");
            if(group.empty())
                group = SS_DEFAULT_GROUP;
            ssConstruct(node, group, remark, address, port, password, method, plugin, pluginopts, udp, tfo, scv);
        }
        else
        {
            protoparam = GetMember(json, "ProtocolParam");
            obfsparam = GetMember(json, "OBFSParam");
            if(group.empty())
                group = SSR_DEFAULT_GROUP;
            ssrConstruct(node, group, remark, address, port, protocol, method, obfs, password, obfsparam, protoparam, udp, tfo, scv);
        }
        break;
    case "VMess"_hash:
        id = GetMember(json, "UserID");
        aid = GetMember(json, "AlterID");
        transprot = GetMember(json, "TransferProtocol");
        faketype = GetMember(json, "FakeType");
        host = GetMember(json, "Host");
        path = GetMember(json, "Path");
        edge = GetMember(json, "Edge");
        tls = GetMember(json, "TLSSecure");
        sni = GetMember(json, "ServerName");
        if(group.empty())
            group = V2RAY_DEFAULT_GROUP;
        vmessConstruct(node, group, remark, address, port, faketype, id, aid, transprot, method, path, host, edge, tls, sni, std::vector<std::string>{}, udp, tfo, scv);
        break;
    case "Socks5"_hash:
        username = GetMember(json, "Username");
        if(group.empty())
            group = SOCKS_DEFAULT_GROUP;
        socksConstruct(node, group, remark, address, port, username, password, udp, tfo, scv);
        break;
    case "HTTP"_hash:
    case "HTTPS"_hash:
        if(group.empty())
            group = HTTP_DEFAULT_GROUP;
        httpConstruct(node, group, remark, address, port, username, password, type == "HTTPS", tfo, scv);
        break;
    case "Trojan"_hash:
        host = GetMember(json, "Host");
        path = GetMember(json, "Path");
        transprot = GetMember(json, "TransferProtocol");
        tls = GetMember(json, "TLSSecure");
        sni = host;
        if(group.empty())
            group = TROJAN_DEFAULT_GROUP;
        trojanConstruct(node, group, remark, address, port, password, transprot, host, path, fp, sni, std::vector<std::string>{}, tls == "true", udp, tfo, scv);
        break;
    case "Snell"_hash:
        obfs = GetMember(json, "OBFS");
        host = GetMember(json, "Host");
        aid = GetMember(json, "SnellVersion");
        if(group.empty())
            group = SNELL_DEFAULT_GROUP;
        snellConstruct(node, group, remark, address, port, password, obfs, host, to_int(aid, 0), udp, tfo, scv);
        break;
    default:
        return;
    }
}

static void parseClashSmux(const Node &smux, Proxy &node)
{
    if(!smux.IsDefined())
        return;
    if(smux["enabled"].IsDefined())
        node.SmuxEnabled = safe_as<bool>(smux["enabled"]);
    if(smux["protocol"].IsDefined())
        smux["protocol"] >>= node.SmuxProtocol;
    if(smux["max-connections"].IsDefined())
        node.SmuxMaxConnections = safe_as<int>(smux["max-connections"]);
    if(smux["min-streams"].IsDefined())
        node.SmuxMinStreams = safe_as<int>(smux["min-streams"]);
    if(smux["max-streams"].IsDefined())
        node.SmuxMaxStreams = safe_as<int>(smux["max-streams"]);
    if(smux["padding"].IsDefined())
        node.SmuxPadding = safe_as<bool>(smux["padding"]);
    if(smux["statistic"].IsDefined())
        node.SmuxStatistic = safe_as<bool>(smux["statistic"]);
    if(smux["only-tcp"].IsDefined())
        node.SmuxOnlyTcp = safe_as<bool>(smux["only-tcp"]);
}

void explodeClash(Node yamlnode, std::vector<Proxy> &nodes)
{
    std::string proxytype, ps, server, port, cipher, group, password, underlying_proxy; //common
    std::string type, id, aid, net, path, host, edge, tls, sni; //vmess
    std::string plugin, pluginopts, pluginopts_mode, pluginopts_host, pluginopts_mux, pluginopts_version, pluginopts_password, client_fingerprint; //ss
    std::string protocol, protoparam, obfs, obfsparam; //ssr
    std::string key, aead, padding_min, padding_max, ascii, http_mask, http_mask_mode, http_mask_tls, http_mask_host, http_mask_multiplex, enable_pure_downlink, disable_http_mask, path_root, handshake_timeout, custom_table; // sudoku
    std::vector<std::string> custom_tables; // sudoku
    std::string server_key, udp_mode; // sudoku v2
    double padding_rate = -1; // sudoku padding-rate, [0, 1]
    int conns = 0; // sudoku v2
    std::string fp, flow, mode, clientFingerprint; //trojan
    std::string user, ip_version; //socks
    std::string ip, ipv6, private_key, public_key, mtu, keepalive, wg_allowed_ips; //wireguard/openvpn
    std::vector<std::string> wg_reserved, wg_peers; // wireguard
    std::string ports, obfs_protocol, up, up_speed, down, down_speed, auth, auth_str, /* obfs, sni,*/ fingerprint, ca, ca_str, recv_window_conn, recv_window, disable_mtu_discovery, hop_interval, alpn; //hysteria
    std::string obfs_password, cwnd, ech_enable, ech_config, initial_stream_receive_window, max_stream_receive_window, initial_connection_receive_window, max_connection_receive_window, udp_mtu, obfs_min_packet_size, obfs_max_packet_size; //hysteria2
    std::string realm_server_url, realm_token, realm_id, realm_sni, realm_fingerprint, realm_certificate, realm_private_key;
    tribool realm_enable, realm_skip_cert_verify;
    std::vector<std::string> realm_stun_servers, realm_alpn_list;
    std::string realm_alpn;
    std::string token, uuid, heartbeat_interval, disable_sni, reduce_rtt, request_timeout, udp_relay_mode, congestion_controller, max_udp_relay_packet_size, max_open_streams, fast_open, version;   //tuic
    std::string idle_session_check_interval, idle_session_timeout, min_idle_session; // anytls
    std::string naive_protocol, naive_extra_headers; // naive
    int naive_insecure_concurrency = 0; // naive
    uint32_t naive_idle_timeout = 0, naive_tunnel_timeout = 0; // naive
    std::vector<std::string> quic_versions; // shadowquic
    std::string bbr_profile, keep_alive_interval, max_datagram_frame_size; // shadowquic
    tribool zero_rtt, disable_mtu_discovery_flag; // shadowquic
    std::string ovpn_proto, ovpn_dev, ovpn_cipher, ovpn_auth, ovpn_ca, ovpn_cert, ovpn_key, ovpn_tls_crypt, ovpn_comp_lzo, ovpn_ping, ovpn_ping_restart, ovpn_tls_auth, ovpn_key_direction, ovpn_handshake_timeout; // openvpn
    StringMap peer_info_map;
    std::string snell_obfs_cert, snell_obfs_key; // snell obfs-opts shadow-tls
    uint16_t snell_obfs_version = 0;
    tribool snell_obfs_cv;
    std::string multiplexing, transfer_protocol, port_range, handshake_mode, traffic_pattern; // mieru
    std::string short_id, packet_encoding, encryption, spider_x; // vless
    int udp_over_tcp_version = 0, udp_over_stream_version = 0; // version variables
    string_array dns_server;
    tribool udp, tfo, scv, udp_over_tcp, reuse, mptcp;
    tribool v2ray_http_upgrade, v2ray_http_upgrade_fast_open, vless_udp, packet_addr_enabled, xudp_enabled, udp_over_stream, flow_show, remote_dns_resolve;
    tribool health_check, quic; // trusttunnel
    std::vector<std::string> alpnList;
    Node singleproxy;
    uint32_t index = nodes.size();
    const std::string section = yamlnode["proxies"].IsDefined() ? "proxies" : "Proxy";
    #define RESET_VARS() proxytype.clear(); ps.clear(); server.clear(); port.clear(); cipher.clear(); group.clear(); password.clear(); underlying_proxy.clear(); type.clear(); id.clear(); aid.clear(); net.clear(); path.clear(); host.clear(); edge.clear(); tls.clear(); sni.clear(); plugin.clear(); pluginopts.clear(); pluginopts_mode.clear(); pluginopts_host.clear(); pluginopts_mux.clear(); pluginopts_version.clear(); pluginopts_password.clear(); client_fingerprint.clear(); peer_info_map.clear(); snell_obfs_cert.clear(); snell_obfs_key.clear(); snell_obfs_version = 0; snell_obfs_cv = tribool(); protocol.clear(); protoparam.clear(); obfs.clear(); obfsparam.clear(); fp.clear(); flow.clear(); mode.clear(); clientFingerprint.clear(); user.clear(); ip_version.clear(); ip.clear(); ipv6.clear(); private_key.clear(); public_key.clear(); mtu.clear(); keepalive.clear(); wg_allowed_ips.clear(); ports.clear(); obfs_protocol.clear(); up.clear(); up_speed.clear(); down.clear(); down_speed.clear(); auth.clear(); auth_str.clear(); fingerprint.clear(); ca.clear(); ca_str.clear(); recv_window_conn.clear(); recv_window.clear(); disable_mtu_discovery.clear(); hop_interval.clear(); alpn.clear(); obfs_password.clear(); cwnd.clear(); ech_enable.clear(); ech_config.clear(); initial_stream_receive_window.clear(); max_stream_receive_window.clear(); initial_connection_receive_window.clear(); max_connection_receive_window.clear(); udp_mtu.clear(); obfs_min_packet_size.clear(); obfs_max_packet_size.clear(); realm_server_url.clear(); realm_token.clear(); realm_id.clear(); realm_sni.clear(); realm_fingerprint.clear(); realm_certificate.clear(); realm_private_key.clear(); realm_enable = tribool(); realm_skip_cert_verify = tribool(); realm_stun_servers.clear(); realm_alpn_list.clear(); realm_alpn.clear(); token.clear(); uuid.clear(); heartbeat_interval.clear(); disable_sni.clear(); reduce_rtt.clear(); request_timeout.clear(); udp_relay_mode.clear(); congestion_controller.clear(); max_udp_relay_packet_size.clear(); max_open_streams.clear(); fast_open.clear(); version.clear(); idle_session_check_interval.clear(); idle_session_timeout.clear(); min_idle_session.clear(); ovpn_proto.clear(); ovpn_dev.clear(); ovpn_cipher.clear(); ovpn_auth.clear(); ovpn_ca.clear(); ovpn_cert.clear(); ovpn_key.clear(); ovpn_tls_crypt.clear(); ovpn_comp_lzo.clear(); ovpn_ping.clear(); ovpn_ping_restart.clear(); ovpn_tls_auth.clear(); ovpn_key_direction.clear(); ovpn_handshake_timeout.clear(); multiplexing.clear(); transfer_protocol.clear(); short_id.clear(); packet_encoding.clear(); spider_x.clear(); dns_server.clear(); wg_reserved.clear(); wg_peers.clear(); udp = tribool(); tfo = tribool(); scv = tribool(); udp_over_tcp = tribool(); reuse = tribool(); mptcp = tribool(); v2ray_http_upgrade = tribool(); v2ray_http_upgrade_fast_open = tribool(); vless_udp = tribool(); flow_show = tribool(); remote_dns_resolve = tribool(); health_check = tribool(); quic = tribool(); encryption.clear(); alpnList.clear(); enable_pure_downlink.clear(); disable_http_mask.clear(); path_root.clear(); handshake_timeout.clear(); http_mask_mode.clear(); http_mask_tls.clear(); http_mask_host.clear(); http_mask_multiplex.clear(); custom_table.clear(); custom_tables.clear(); server_key.clear(); udp_mode.clear(); padding_rate = -1; conns = 0; quic_versions.clear(); bbr_profile.clear(); keep_alive_interval.clear(); max_datagram_frame_size.clear(); zero_rtt = tribool(); disable_mtu_discovery_flag = tribool(); naive_protocol.clear(); naive_extra_headers.clear(); naive_insecure_concurrency = 0; naive_idle_timeout = 0; naive_tunnel_timeout = 0;
    for(uint32_t i = 0; i < yamlnode[section].size(); i++)
    {
        Proxy node;
        RESET_VARS();
        singleproxy = yamlnode[section][i];
        singleproxy["type"] >>= proxytype;
        singleproxy["name"] >>= ps;
        singleproxy["server"] >>= server;
        singleproxy["port"] >>= port;
        if(singleproxy["dialer-proxy"].IsDefined())
            singleproxy["dialer-proxy"] >>= underlying_proxy;
        else if(singleproxy["underlying-proxy"].IsDefined())
            singleproxy["underlying-proxy"] >>= underlying_proxy;
        singleproxy["port-range"] >>= ports;
        if((port.empty() || port == "0") && ports.empty())
        {
            // mihomo cbfc624: tsubasa may omit port when a ports list is given
            bool tsubasa_ports_only = proxytype == "tsubasa" &&
                                      singleproxy["ports"].IsDefined() &&
                                      !safe_as<std::string>(singleproxy["ports"]).empty();
            if(proxytype != "tailscale" && proxytype != "zerotier" && !tsubasa_ports_only)
                continue;
        }
        udp = safe_as<std::string>(singleproxy["udp"]);
        tfo = safe_as<std::string>(singleproxy["fast-open"]);
        if(tfo.is_undef())
            tfo = safe_as<std::string>(singleproxy["tfo"]);
        if(singleproxy["skip-cert-verify"].IsDefined())
            scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
        if(singleproxy["name-cert-verify"].IsDefined())
            singleproxy["name-cert-verify"] >>= node.NameCertVerify;
        switch(hash_(proxytype))
        {
        case "vmess"_hash:
            group = V2RAY_DEFAULT_GROUP;
            singleproxy["uuid"] >>= id;
            if(id.length() < 36)
                break;
            singleproxy["alterId"] >>= aid;
            singleproxy["cipher"] >>= cipher;
            net = singleproxy["network"].IsDefined() ? safe_as<std::string>(singleproxy["network"]) : "tcp";
            singleproxy["servername"] >>= sni;
            singleproxy["fingerprint"] >>= fingerprint;
            singleproxy["client-fingerprint"] >>= fp;
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= ca;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= private_key;
            switch(hash_(net))
            {
            case "http"_hash:
                if(singleproxy["http-opts"]["method"].IsDefined())
                    singleproxy["http-opts"]["method"] >>= node.HTTPOptsMethod;
                if(singleproxy["http-opts"]["path"].IsDefined() && singleproxy["http-opts"]["path"].IsSequence())
                {
                    for(const auto &item : singleproxy["http-opts"]["path"])
                        node.HTTPOptsPaths.push_back(safe_as<std::string>(item));
                    if(!node.HTTPOptsPaths.empty())
                        path = node.HTTPOptsPaths[0];
                }
                else
                {
                    singleproxy["http-opts"]["path"][0] >>= path;
                    if(!path.empty())
                        node.HTTPOptsPaths.push_back(path);
                }
                if(singleproxy["http-opts"]["headers"].IsDefined() && singleproxy["http-opts"]["headers"].IsMap())
                {
                    node.HTTPOptsHeaders = encodeHTTPHeaderMap(singleproxy["http-opts"]["headers"]);
                }
                singleproxy["http-opts"]["headers"]["Host"][0] >>= host;
                edge.clear();
                break;
            case "ws"_hash:
                if(singleproxy["ws-opts"].IsDefined())
                {
                    path = singleproxy["ws-opts"]["path"].IsDefined() ? safe_as<std::string>(singleproxy["ws-opts"]["path"]) : "/";
                    if(singleproxy["ws-opts"]["headers"].IsDefined())
                    {
                        auto headers = singleproxy["ws-opts"]["headers"];
                        headers["Host"] >>= host;
                        headers["Edge"] >>= edge;
                        if(headers["v2ray-http-upgrade"].IsDefined())
                        {
                            v2ray_http_upgrade = safe_as<bool>(headers["v2ray-http-upgrade"]);
                            singleproxy["ws-opts"]["headers"].remove("v2ray-http-upgrade");
                        }
                        if(headers["v2ray-http-upgrade-fast-open"].IsDefined())
                        {
                            v2ray_http_upgrade_fast_open = safe_as<bool>(headers["v2ray-http-upgrade-fast-open"]);
                            singleproxy["ws-opts"]["headers"].remove("v2ray-http-upgrade-fast-open");
                        }
                    }
                    if(singleproxy["ws-opts"]["headers"].IsDefined() && singleproxy["ws-opts"]["headers"].IsMap())
                        node.WsHeadersMap = encodeHTTPHeaderMap(singleproxy["ws-opts"]["headers"]);
                    if(singleproxy["ws-opts"]["early-data-header-name"].IsDefined())
                        node.WsEarlyDataHeaderName = safe_as<std::string>(singleproxy["ws-opts"]["early-data-header-name"]);
                    if(singleproxy["ws-opts"]["max-early-data"].IsDefined())
                        node.WsMaxEarlyData = to_int(safe_as<std::string>(singleproxy["ws-opts"]["max-early-data"]), 0);
                    if(singleproxy["ws-opts"]["v2ray-http-upgrade"].IsDefined())
                        v2ray_http_upgrade = safe_as<bool>(singleproxy["ws-opts"]["v2ray-http-upgrade"]);
                    if(singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"].IsDefined())
                        v2ray_http_upgrade_fast_open = safe_as<bool>(singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"]);
                }
                else
                {
                    path = singleproxy["ws-path"].IsDefined() ? safe_as<std::string>(singleproxy["ws-path"]) : "/";
                    singleproxy["ws-headers"]["Host"] >>= host;
                    singleproxy["ws-headers"]["Edge"] >>= edge;
                }
                break;
            case "h2"_hash:
                singleproxy["h2-opts"]["path"] >>= path;
                if(singleproxy["h2-opts"]["host"].IsDefined() && singleproxy["h2-opts"]["host"].IsSequence())
                {
                    for(const auto &item : singleproxy["h2-opts"]["host"])
                        node.H2Hosts.push_back(safe_as<std::string>(item));
                    if(!node.H2Hosts.empty())
                        host = node.H2Hosts[0];
                }
                edge.clear();
                if(singleproxy["ech-opts"].IsDefined())
                {
                    if(singleproxy["ech-opts"]["enable"].IsDefined())
                        node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                    if(singleproxy["ech-opts"]["config"].IsDefined())
                        node.EchConfig = safe_as<std::string>(singleproxy["ech-opts"]["config"]);
                    if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                        singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
                }
                break;
            case "grpc"_hash:
                singleproxy["servername"] >>= host;
                if(singleproxy["grpc-opts"].IsDefined())
                    singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                else if(singleproxy["grpc-service-name"].IsDefined())
                    singleproxy["grpc-service-name"] >>= path;
                if(!path.empty())
                    node.GrpcServiceName = path;
                if(singleproxy["grpc-opts"]["grpc-user-agent"].IsDefined())
                    singleproxy["grpc-opts"]["grpc-user-agent"] >>= node.GrpcUserAgent;
                if(singleproxy["grpc-opts"]["ping-interval"].IsDefined())
                    node.GrpcPingInterval = safe_as<uint32_t>(singleproxy["grpc-opts"]["ping-interval"]);
                if(singleproxy["grpc-opts"]["max-connections"].IsDefined())
                    node.GrpcMaxConnections = safe_as<uint32_t>(singleproxy["grpc-opts"]["max-connections"]);
                if(singleproxy["grpc-opts"]["min-streams"].IsDefined())
                    node.GrpcMinStreams = safe_as<uint32_t>(singleproxy["grpc-opts"]["min-streams"]);
                if(singleproxy["grpc-opts"]["max-streams"].IsDefined())
                    node.GrpcMaxStreams = safe_as<uint32_t>(singleproxy["grpc-opts"]["max-streams"]);
                edge.clear();
                if(singleproxy["ech-opts"].IsDefined())
                {
                    if(singleproxy["ech-opts"]["enable"].IsDefined())
                        node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                    if(singleproxy["ech-opts"]["config"].IsDefined())
                        node.EchConfig = safe_as<std::string>(singleproxy["ech-opts"]["config"]);
                    if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                        singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
                }
                break;
            case "quic"_hash:
                singleproxy["quic-opts"]["security"] >>= host;
                singleproxy["quic-opts"]["key"] >>= path;
                break;
            case "mkcp"_hash:
                if(singleproxy["mkcp-opts"].IsDefined())
                {
                    if(singleproxy["mkcp-opts"]["mtu"].IsDefined()) node.MKCPMtu = safe_as<uint32_t>(singleproxy["mkcp-opts"]["mtu"]);
                    if(singleproxy["mkcp-opts"]["tti"].IsDefined()) node.MKCPTTI = safe_as<uint32_t>(singleproxy["mkcp-opts"]["tti"]);
                    if(singleproxy["mkcp-opts"]["uplink-capacity"].IsDefined()) node.MKCPUplinkCapacity = safe_as<uint32_t>(singleproxy["mkcp-opts"]["uplink-capacity"]);
                    if(singleproxy["mkcp-opts"]["downlink-capacity"].IsDefined()) node.MKCPDownlinkCapacity = safe_as<uint32_t>(singleproxy["mkcp-opts"]["downlink-capacity"]);
                    if(singleproxy["mkcp-opts"]["congestion"].IsDefined()) node.MKCPCongestion = safe_as<bool>(singleproxy["mkcp-opts"]["congestion"]);
                    if(singleproxy["mkcp-opts"]["write-buffer"].IsDefined()) node.MKCPWriteBuffer = safe_as<uint32_t>(singleproxy["mkcp-opts"]["write-buffer"]);
                    if(singleproxy["mkcp-opts"]["read-buffer"].IsDefined()) node.MKCPReadBuffer = safe_as<uint32_t>(singleproxy["mkcp-opts"]["read-buffer"]);
                    if(singleproxy["mkcp-opts"]["seed"].IsDefined()) singleproxy["mkcp-opts"]["seed"] >>= node.MKCPSeed;
                    if(singleproxy["mkcp-opts"]["header"].IsDefined()) singleproxy["mkcp-opts"]["header"] >>= node.MKCPHeader;
                }
                break;
            case "mekya"_hash:
                if(singleproxy["mekya-opts"].IsDefined())
                {
                    if(singleproxy["mekya-opts"]["url"].IsDefined()) singleproxy["mekya-opts"]["url"] >>= node.MekyaURL;
                    if(singleproxy["mekya-opts"]["max-write-delay"].IsDefined()) node.MekyaMaxWriteDelay = safe_as<int>(singleproxy["mekya-opts"]["max-write-delay"]);
                    if(singleproxy["mekya-opts"]["max-request-size"].IsDefined()) node.MekyaMaxRequestSize = safe_as<int>(singleproxy["mekya-opts"]["max-request-size"]);
                    if(singleproxy["mekya-opts"]["polling-interval-initial"].IsDefined()) node.MekyaPollingIntervalInitial = safe_as<int>(singleproxy["mekya-opts"]["polling-interval-initial"]);
                    if(singleproxy["mekya-opts"]["h2-pool-size"].IsDefined()) node.MekyaH2PoolSize = safe_as<int>(singleproxy["mekya-opts"]["h2-pool-size"]);
                    if(singleproxy["mekya-opts"]["kcp"].IsDefined())
                    {
                        if(singleproxy["mekya-opts"]["kcp"]["mtu"].IsDefined()) node.MekyaMKCPMtu = safe_as<uint32_t>(singleproxy["mekya-opts"]["kcp"]["mtu"]);
                        if(singleproxy["mekya-opts"]["kcp"]["tti"].IsDefined()) node.MekyaMKCPTTI = safe_as<uint32_t>(singleproxy["mekya-opts"]["kcp"]["tti"]);
                        if(singleproxy["mekya-opts"]["kcp"]["uplink-capacity"].IsDefined()) node.MekyaMKCPUplinkCapacity = safe_as<uint32_t>(singleproxy["mekya-opts"]["kcp"]["uplink-capacity"]);
                        if(singleproxy["mekya-opts"]["kcp"]["downlink-capacity"].IsDefined()) node.MekyaMKCPDownlinkCapacity = safe_as<uint32_t>(singleproxy["mekya-opts"]["kcp"]["downlink-capacity"]);
                        if(singleproxy["mekya-opts"]["kcp"]["congestion"].IsDefined()) node.MekyaMKCPCongestion = safe_as<bool>(singleproxy["mekya-opts"]["kcp"]["congestion"]);
                        if(singleproxy["mekya-opts"]["kcp"]["write-buffer"].IsDefined()) node.MekyaMKCPWriteBuffer = safe_as<uint32_t>(singleproxy["mekya-opts"]["kcp"]["write-buffer"]);
                        if(singleproxy["mekya-opts"]["kcp"]["read-buffer"].IsDefined()) node.MekyaMKCPReadBuffer = safe_as<uint32_t>(singleproxy["mekya-opts"]["kcp"]["read-buffer"]);
                        if(singleproxy["mekya-opts"]["kcp"]["seed"].IsDefined()) singleproxy["mekya-opts"]["kcp"]["seed"] >>= node.MekyaMKCPSeed;
                        if(singleproxy["mekya-opts"]["kcp"]["header"].IsDefined()) singleproxy["mekya-opts"]["kcp"]["header"] >>= node.MekyaMKCPHeader;
                    }
                }
                break;
            }
            if(singleproxy["ech-opts"].IsDefined())
            {
                if(singleproxy["ech-opts"]["enable"].IsDefined())
                    node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                if(singleproxy["ech-opts"]["config"].IsDefined())
                    node.EchConfig = safe_as<std::string>(singleproxy["ech-opts"]["config"]);
                if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                    singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
            }
            tls = safe_as<std::string>(singleproxy["tls"]) == "true" ? "tls" : "";
            singleproxy["alpn"] >>= alpnList;
            if(singleproxy["authenticated-length"].IsDefined())
                node.AuthenticatedLength = safe_as<bool>(singleproxy["authenticated-length"]);
            if(singleproxy["global-padding"].IsDefined())
                node.GlobalPadding = safe_as<bool>(singleproxy["global-padding"]);
            if(singleproxy["packet-encoding"].IsDefined())
                singleproxy["packet-encoding"] >>= node.PacketEncoding;
            if(singleproxy["packet-addr"].IsDefined())
                packet_addr_enabled = safe_as<bool>(singleproxy["packet-addr"]);
            if(singleproxy["xudp"].IsDefined())
                xudp_enabled = safe_as<bool>(singleproxy["xudp"]);
            if(singleproxy["reality-opts"].IsDefined())
            {
                if(singleproxy["reality-opts"]["public-key"].IsDefined())
                    singleproxy["reality-opts"]["public-key"] >>= node.PublicKey;
                if(singleproxy["reality-opts"]["short-id"].IsDefined())
                    singleproxy["reality-opts"]["short-id"] >>= node.ShortID;
                if(singleproxy["reality-opts"]["support-x25519mlkem768"].IsDefined())
                    node.SupportX25519Mlkem768 = safe_as<bool>(singleproxy["reality-opts"]["support-x25519mlkem768"]);
                if(singleproxy["reality-opts"]["servername"].IsDefined())
                    singleproxy["reality-opts"]["servername"] >>= node.ServerName;
                if(singleproxy["reality-opts"]["spiderX"].IsDefined())
                    singleproxy["reality-opts"]["spiderX"] >>= node.SpiderX;
                else if(singleproxy["reality-opts"]["spider-x"].IsDefined())
                    singleproxy["reality-opts"]["spider-x"] >>= node.SpiderX;
                else if(singleproxy["reality-opts"]["spx"].IsDefined())
                    singleproxy["reality-opts"]["spx"] >>= node.SpiderX;
            }
            if(singleproxy["tlsmirror-opts"].IsDefined())
            {
                if(singleproxy["tlsmirror-opts"]["primary-key"].IsDefined())
                    singleproxy["tlsmirror-opts"]["primary-key"] >>= node.TLSMirrorPrimaryKey;
                if(singleproxy["tlsmirror-opts"]["explicit-nonce-ciphersuites"].IsDefined() && singleproxy["tlsmirror-opts"]["explicit-nonce-ciphersuites"].IsSequence())
                {
                    for(const auto &item : singleproxy["tlsmirror-opts"]["explicit-nonce-ciphersuites"])
                        node.TLSMirrorExplicitNonceCipherSuites.push_back(safe_as<std::string>(item));
                }
                if(singleproxy["tlsmirror-opts"]["defer-instance-derived-write-time"].IsDefined())
                {
                    if(singleproxy["tlsmirror-opts"]["defer-instance-derived-write-time"]["base-nanoseconds"].IsDefined())
                        node.TLSMirrorDeferBaseNs = safe_as<uint64_t>(singleproxy["tlsmirror-opts"]["defer-instance-derived-write-time"]["base-nanoseconds"]);
                    if(singleproxy["tlsmirror-opts"]["defer-instance-derived-write-time"]["uniform-random-multiplier-nanoseconds"].IsDefined())
                        node.TLSMirrorDeferRandomNs = safe_as<uint64_t>(singleproxy["tlsmirror-opts"]["defer-instance-derived-write-time"]["uniform-random-multiplier-nanoseconds"]);
                }
                if(singleproxy["tlsmirror-opts"]["transport-layer-padding"].IsDefined())
                {
                    if(singleproxy["tlsmirror-opts"]["transport-layer-padding"]["enabled"].IsDefined())
                        node.TLSMirrorTransportPadding = safe_as<bool>(singleproxy["tlsmirror-opts"]["transport-layer-padding"]["enabled"]);
                }
                if(singleproxy["tlsmirror-opts"]["connection-enrolment"].IsDefined())
                    node.TLSMirrorConnectionEnrolment = YAML::Dump(singleproxy["tlsmirror-opts"]["connection-enrolment"]);
                if(singleproxy["tlsmirror-opts"]["embedded-traffic-generator"].IsDefined())
                    node.TLSMirrorEmbeddedTrafficGenerator = YAML::Dump(singleproxy["tlsmirror-opts"]["embedded-traffic-generator"]);
                if(singleproxy["tlsmirror-opts"]["sequence-watermarking-enabled"].IsDefined())
                    node.TLSMirrorSequenceWatermarking = safe_as<bool>(singleproxy["tlsmirror-opts"]["sequence-watermarking-enabled"]);
            }
            if(singleproxy["mptcp"].IsDefined())
                node.MPTCP = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(singleproxy["shadow-tls-opts"].IsDefined())
            {
                if(singleproxy["shadow-tls-opts"]["password"].IsDefined())
                    singleproxy["shadow-tls-opts"]["password"] >>= node.ObfsPassword;
                if(singleproxy["shadow-tls-opts"]["version"].IsDefined())
                    node.ObfsVersion = safe_as<uint16_t>(singleproxy["shadow-tls-opts"]["version"]);
            }
            if(singleproxy["restls-opts"].IsDefined())
            {
                if(singleproxy["restls-opts"]["password"].IsDefined())
                    singleproxy["restls-opts"]["password"] >>= node.ObfsPassword;
                if(singleproxy["restls-opts"]["version-hint"].IsDefined())
                    singleproxy["restls-opts"]["version-hint"] >>= node.ObfsVersionHint;
                if(singleproxy["restls-opts"]["restls-script"].IsDefined())
                    singleproxy["restls-opts"]["restls-script"] >>= node.ObfsRestlsScript;
            }
            if(singleproxy["jls-opts"].IsDefined())
            {
                if(singleproxy["jls-opts"]["username"].IsDefined())
                    singleproxy["jls-opts"]["username"] >>= node.ObfsUsername;
                if(singleproxy["jls-opts"]["password"].IsDefined())
                    singleproxy["jls-opts"]["password"] >>= node.ObfsPassword;
            }

            vmessConstruct(node, group, ps, server, port, "", id, aid, net, cipher, path, host, edge, tls, sni, alpnList, udp, tfo, scv, tribool(), underlying_proxy, fingerprint, fp, v2ray_http_upgrade, v2ray_http_upgrade_fast_open, ca, private_key, packet_addr_enabled, xudp_enabled);
            break;
        case "ss"_hash:
            group = SS_DEFAULT_GROUP;
            singleproxy["cipher"] >>= cipher;
            singleproxy["password"] >>= password;
            if(singleproxy["plugin"].IsDefined())
            {
                switch(hash_(safe_as<std::string>(singleproxy["plugin"])))
                {
                case "obfs"_hash:
                    plugin = "obfs-local";
                    if(singleproxy["plugin-opts"].IsDefined())
                    {
                        singleproxy["plugin-opts"]["mode"] >>= pluginopts_mode;
                        singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                    }
                    break;
                case "v2ray-plugin"_hash:
                    plugin = "v2ray-plugin";
                    if(singleproxy["plugin-opts"].IsDefined())
                    {
                        singleproxy["plugin-opts"]["mode"] >>= pluginopts_mode;
                        singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                        tls = safe_as<bool>(singleproxy["plugin-opts"]["tls"]) ? "tls;" : "";
                        singleproxy["plugin-opts"]["path"] >>= path;
                        if(singleproxy["plugin-opts"]["mux"].IsDefined())
                        {
                            const std::string mux_value = toLower(trim(safe_as<std::string>(singleproxy["plugin-opts"]["mux"])));
                            pluginopts_mux = (mux_value == "1" || mux_value == "true" || mux_value == "yes" || mux_value == "on") ? "4" : "";
                        }
                        else
                        {
                            pluginopts_mux.clear();
                        }
                        std::string fingerprint, server_name, certificate, private_key;
                        tribool v2ray_http_upgrade, v2ray_http_upgrade_fast_open, skip_cert_verify;
                        if(singleproxy["plugin-opts"]["fingerprint"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["fingerprint"] >>= fingerprint;
                            if(!fingerprint.empty())
                                pluginopts += "fingerprint=" + fingerprint + ";";
                        }
                        if(singleproxy["plugin-opts"]["server_name"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["server_name"] >>= server_name;
                            if(!server_name.empty())
                                pluginopts += "server_name=" + server_name + ";";
                        }
                        if(singleproxy["plugin-opts"]["certificate"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["certificate"] >>= certificate;
                            if(!certificate.empty())
                            {
                                node.Certificate = certificate;
                                pluginopts += "certificate=" + certificate + ";";
                            }
                        }
                        if(singleproxy["plugin-opts"]["private-key"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["private-key"] >>= private_key;
                            if(!private_key.empty())
                            {
                                node.CertificateKey = private_key;
                                pluginopts += "private-key=" + private_key + ";";
                            }
                        }
                        if(singleproxy["plugin-opts"]["v2ray-http-upgrade"].IsDefined())
                        {
                            v2ray_http_upgrade = safe_as<bool>(singleproxy["plugin-opts"]["v2ray-http-upgrade"]);
                            node.V2rayHttpUpgrade = v2ray_http_upgrade;
                            pluginopts += "v2ray-http-upgrade=" + std::string(v2ray_http_upgrade ? "true" : "false") + ";";
                        }
                        if(singleproxy["plugin-opts"]["v2ray-http-upgrade-fast-open"].IsDefined())
                        {
                            v2ray_http_upgrade_fast_open = safe_as<bool>(singleproxy["plugin-opts"]["v2ray-http-upgrade-fast-open"]);
                            node.V2rayHttpUpgradeFastOpen = v2ray_http_upgrade_fast_open;
                            pluginopts += "v2ray-http-upgrade-fast-open=" + std::string(v2ray_http_upgrade_fast_open ? "true" : "false") + ";";
                        }
                        if(singleproxy["plugin-opts"]["skip-cert-verify"].IsDefined())
                        {
                            skip_cert_verify = safe_as<bool>(singleproxy["plugin-opts"]["skip-cert-verify"]);
                            pluginopts += "skip-cert-verify=" + std::string(skip_cert_verify ? "true" : "false") + ";";
                        }
                        if(singleproxy["plugin-opts"]["name-cert-verify"].IsDefined())
                        {
                            std::string name_cert_verify;
                            singleproxy["plugin-opts"]["name-cert-verify"] >>= name_cert_verify;
                            if(!name_cert_verify.empty())
                                pluginopts += "name-cert-verify=" + name_cert_verify + ";";
                        }
                        if(singleproxy["plugin-opts"]["headers"].IsDefined() && singleproxy["plugin-opts"]["headers"].IsMap())
                        {
                            std::string headers_str;
                            for(const auto& header : singleproxy["plugin-opts"]["headers"])
                            {
                                if(!headers_str.empty()) headers_str += ";";
                                headers_str += safe_as<std::string>(header.first) + "=" + safe_as<std::string>(header.second);
                            }
                            if(!headers_str.empty())
                                pluginopts += "headers=" + headers_str + ";";
                        }
                        if(singleproxy["plugin-opts"]["ech-opts"].IsDefined())
                        {
                            if(singleproxy["plugin-opts"]["ech-opts"]["enable"].IsDefined())
                            {
                                bool enable = safe_as<bool>(singleproxy["plugin-opts"]["ech-opts"]["enable"]);
                                node.EchEnable = enable;
                                pluginopts += "ech=" + std::string(enable ? "true" : "false") + ";";
                            }
                            if(singleproxy["plugin-opts"]["ech-opts"]["config"].IsDefined())
                            {
                                std::string config = safe_as<std::string>(singleproxy["plugin-opts"]["ech-opts"]["config"]);
                                node.EchConfig = config;
                                pluginopts += "ech-config=" + config + ";";
                            }
                            if(singleproxy["plugin-opts"]["ech-opts"]["query-server-name"].IsDefined())
                            {
                                std::string query_server_name = safe_as<std::string>(singleproxy["plugin-opts"]["ech-opts"]["query-server-name"]);
                                node.EchQueryServerName = query_server_name;
                                pluginopts += "ech-query-server-name=" + query_server_name + ";";
                            }
                        }
                    }
                    break;
                case "shadow-tls"_hash:
                    plugin = "shadow-tls";
                    if(singleproxy["plugin-opts"].IsDefined())
                    {
                        singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                        singleproxy["plugin-opts"]["password"] >>= pluginopts_password;
                        singleproxy["plugin-opts"]["version"] >>= pluginopts_version;
                        if(singleproxy["plugin-opts"]["alpn"].IsDefined() && singleproxy["plugin-opts"]["alpn"].IsSequence())
                        {
                            std::string alpn_str;
                            for(std::size_t i = 0; i < singleproxy["plugin-opts"]["alpn"].size(); ++i)
                            {
                                if(i > 0) alpn_str += ",";
                                alpn_str += safe_as<std::string>(singleproxy["plugin-opts"]["alpn"][i]);
                            }
                            if(!alpn_str.empty())
                                pluginopts += "alpn=" + alpn_str + ";";
                        }
                        else if(singleproxy["plugin-opts"]["alpn"].IsDefined())
                        {
                            std::string alpn = safe_as<std::string>(singleproxy["plugin-opts"]["alpn"]);
                            pluginopts += "alpn=" + alpn + ";";
                        }
                        if(singleproxy["plugin-opts"]["fingerprint"].IsDefined())
                        {
                            std::string fp;
                            singleproxy["plugin-opts"]["fingerprint"] >>= fp;
                            if(!fp.empty())
                            {
                                node.Fingerprint = fp;
                                pluginopts += "fingerprint=" + fp + ";";
                            }
                        }
                        if(singleproxy["plugin-opts"]["skip-cert-verify"].IsDefined())
                        {
                            tribool skip_cv = safe_as<bool>(singleproxy["plugin-opts"]["skip-cert-verify"]);
                            pluginopts += "skip-cert-verify=" + std::string(skip_cv ? "true" : "false") + ";";
                        }
                        if(singleproxy["plugin-opts"]["name-cert-verify"].IsDefined())
                        {
                            std::string name_cert_verify;
                            singleproxy["plugin-opts"]["name-cert-verify"] >>= name_cert_verify;
                            if(!name_cert_verify.empty())
                                pluginopts += "name-cert-verify=" + name_cert_verify + ";";
                        }
                        if(singleproxy["plugin-opts"]["certificate"].IsDefined())
                        {
                            std::string certificate;
                            singleproxy["plugin-opts"]["certificate"] >>= certificate;
                            if(!certificate.empty())
                            {
                                node.Certificate = certificate;
                                pluginopts += "certificate=" + certificate + ";";
                            }
                        }
                        if(singleproxy["plugin-opts"]["private-key"].IsDefined())
                        {
                            std::string private_key;
                            singleproxy["plugin-opts"]["private-key"] >>= private_key;
                            if(!private_key.empty())
                            {
                                node.CertificateKey = private_key;
                                pluginopts += "private-key=" + private_key + ";";
                            }
                        }
                        if(singleproxy["plugin-opts"]["client-fingerprint"].IsDefined())
                        {
                            std::string cf;
                            singleproxy["plugin-opts"]["client-fingerprint"] >>= cf;
                            if(!cf.empty())
                                pluginopts += "client-fingerprint=" + cf + ";";
                        }
                    }
                    break;
                case "gost-plugin"_hash:
                    plugin = "gost-plugin";
                    if(singleproxy["plugin-opts"].IsDefined())
                    {
                        singleproxy["plugin-opts"]["mode"] >>= pluginopts_mode;
                        singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                        tls = safe_as<bool>(singleproxy["plugin-opts"]["tls"]) ? "tls;" : "";
                        singleproxy["plugin-opts"]["path"] >>= path;
                        if(singleproxy["plugin-opts"]["mux"].IsDefined())
                        {
                            const std::string mux_value = toLower(trim(safe_as<std::string>(singleproxy["plugin-opts"]["mux"])));
                            pluginopts_mux = (mux_value == "1" || mux_value == "true" || mux_value == "yes" || mux_value == "on") ? "mux=4;" : "";
                        }
                        else
                        {
                            pluginopts_mux.clear();
                        }
                        std::string fingerprint, server_name, certificate, private_key;
                        tribool skip_cert_verify;
                        if(singleproxy["plugin-opts"]["fingerprint"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["fingerprint"] >>= fingerprint;
                            if(!fingerprint.empty())
                                pluginopts += "fingerprint=" + fingerprint + ";";
                        }
                        if(singleproxy["plugin-opts"]["server_name"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["server_name"] >>= server_name;
                            if(!server_name.empty())
                                pluginopts += "server_name=" + server_name + ";";
                        }
                        if(singleproxy["plugin-opts"]["certificate"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["certificate"] >>= certificate;
                            if(!certificate.empty())
                            {
                                node.Certificate = certificate;
                                pluginopts += "certificate=" + certificate + ";";
                            }
                        }
                        if(singleproxy["plugin-opts"]["private-key"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["private-key"] >>= private_key;
                            if(!private_key.empty())
                            {
                                node.CertificateKey = private_key;
                                pluginopts += "private-key=" + private_key + ";";
                            }
                        }
                        if(singleproxy["plugin-opts"]["skip-cert-verify"].IsDefined())
                        {
                            skip_cert_verify = safe_as<bool>(singleproxy["plugin-opts"]["skip-cert-verify"]);
                            pluginopts += "skip-cert-verify=" + std::string(skip_cert_verify ? "true" : "false") + ";";
                        }
                        if(singleproxy["plugin-opts"]["name-cert-verify"].IsDefined())
                        {
                            std::string name_cert_verify;
                            singleproxy["plugin-opts"]["name-cert-verify"] >>= name_cert_verify;
                            if(!name_cert_verify.empty())
                                pluginopts += "name-cert-verify=" + name_cert_verify + ";";
                        }
                        if(singleproxy["plugin-opts"]["headers"].IsDefined() && singleproxy["plugin-opts"]["headers"].IsMap())
                        {
                            std::string headers_str;
                            for(const auto& header : singleproxy["plugin-opts"]["headers"])
                            {
                                if(!headers_str.empty()) headers_str += ";";
                                headers_str += safe_as<std::string>(header.first) + "=" + safe_as<std::string>(header.second);
                            }
                            if(!headers_str.empty())
                                pluginopts += "headers=" + headers_str + ";";
                        }
                    }
                    break;
                case "restls"_hash:
                    plugin = "restls";
                    if(singleproxy["plugin-opts"].IsDefined())
                    {
                        if(singleproxy["plugin-opts"]["host"].IsDefined() && !singleproxy["plugin-opts"]["host"].IsMap())
                            singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                        singleproxy["plugin-opts"]["password"] >>= pluginopts_password;
                        std::string version_hint, restls_script;
                        if(singleproxy["plugin-opts"]["version-hint"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["version-hint"] >>= version_hint;
                            pluginopts += "version-hint=" + version_hint + ";";
                        }
                        if(singleproxy["plugin-opts"]["restls-script"].IsDefined())
                        {
                            singleproxy["plugin-opts"]["restls-script"] >>= restls_script;
                            pluginopts += "restls-script=" + restls_script + ";";
                        }
                        if(singleproxy["plugin-opts"]["fingerprint"].IsDefined())
                        {
                            std::string fp;
                            singleproxy["plugin-opts"]["fingerprint"] >>= fp;
                            if(!fp.empty())
                            {
                                node.Fingerprint = fp;
                                pluginopts += "fingerprint=" + fp + ";";
                            }
                        }
                        if(singleproxy["plugin-opts"]["skip-cert-verify"].IsDefined())
                        {
                            tribool skip_cv = safe_as<bool>(singleproxy["plugin-opts"]["skip-cert-verify"]);
                            pluginopts += "skip-cert-verify=" + std::string(skip_cv ? "true" : "false") + ";";
                        }
                        if(singleproxy["plugin-opts"]["name-cert-verify"].IsDefined())
                        {
                            std::string name_cert_verify;
                            singleproxy["plugin-opts"]["name-cert-verify"] >>= name_cert_verify;
                            if(!name_cert_verify.empty())
                                pluginopts += "name-cert-verify=" + name_cert_verify + ";";
                        }
                        if(singleproxy["plugin-opts"]["force-tls12"].IsDefined())
                        {
                            bool force_tls12 = safe_as<bool>(singleproxy["plugin-opts"]["force-tls12"]);
                            pluginopts += "force-tls12=" + std::string(force_tls12 ? "true" : "false") + ";";
                        }
                    }
                    break;
                case "jls"_hash:
                    plugin = "jls";
                    if(singleproxy["plugin-opts"].IsDefined())
                    {
                        singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                        singleproxy["plugin-opts"]["username"] >>= user;
                        singleproxy["plugin-opts"]["password"] >>= pluginopts_password;
                        if(singleproxy["plugin-opts"]["alpn"].IsDefined())
                            singleproxy["plugin-opts"]["alpn"] >>= alpnList;
                    }
                    break;
                case "kcptun"_hash:
                    plugin = "kcptun";
                    if(singleproxy["plugin-opts"].IsDefined())
                    {
                        if(singleproxy["plugin-opts"]["key"].IsDefined()) singleproxy["plugin-opts"]["key"] >>= node.KCPKey;
                        if(singleproxy["plugin-opts"]["crypt"].IsDefined()) singleproxy["plugin-opts"]["crypt"] >>= node.KCPCrypt;
                        if(singleproxy["plugin-opts"]["mode"].IsDefined()) singleproxy["plugin-opts"]["mode"] >>= node.KCPMode;
                        if(singleproxy["plugin-opts"]["conn"].IsDefined()) node.KCPConn = safe_as<int>(singleproxy["plugin-opts"]["conn"]);
                        if(singleproxy["plugin-opts"]["autoexpire"].IsDefined()) node.KCPAutoExpire = safe_as<int>(singleproxy["plugin-opts"]["autoexpire"]);
                        if(singleproxy["plugin-opts"]["scavengettl"].IsDefined()) node.KCPScavengeTTL = safe_as<int>(singleproxy["plugin-opts"]["scavengettl"]);
                        if(singleproxy["plugin-opts"]["mtu"].IsDefined()) node.KCPMtu = safe_as<int>(singleproxy["plugin-opts"]["mtu"]);
                        if(singleproxy["plugin-opts"]["ratelimit"].IsDefined()) node.KCPRateLimit = safe_as<int>(singleproxy["plugin-opts"]["ratelimit"]);
                        if(singleproxy["plugin-opts"]["sndwnd"].IsDefined()) node.KCPSndWnd = safe_as<int>(singleproxy["plugin-opts"]["sndwnd"]);
                        if(singleproxy["plugin-opts"]["rcvwnd"].IsDefined()) node.KCPRcvWnd = safe_as<int>(singleproxy["plugin-opts"]["rcvwnd"]);
                        if(singleproxy["plugin-opts"]["datashard"].IsDefined()) node.KCPDataShard = safe_as<int>(singleproxy["plugin-opts"]["datashard"]);
                        if(singleproxy["plugin-opts"]["parityshard"].IsDefined()) node.KCPParityShard = safe_as<int>(singleproxy["plugin-opts"]["parityshard"]);
                        if(singleproxy["plugin-opts"]["dscp"].IsDefined()) node.KCPDSCP = safe_as<int>(singleproxy["plugin-opts"]["dscp"]);
                        if(singleproxy["plugin-opts"]["nocomp"].IsDefined()) node.KCPNoComp = safe_as<bool>(singleproxy["plugin-opts"]["nocomp"]);
                        if(singleproxy["plugin-opts"]["acknodelay"].IsDefined()) node.KCPAckNoDelay = safe_as<bool>(singleproxy["plugin-opts"]["acknodelay"]);
                        if(singleproxy["plugin-opts"]["nodelay"].IsDefined()) node.KCPNodelay = safe_as<int>(singleproxy["plugin-opts"]["nodelay"]);
                        if(singleproxy["plugin-opts"]["interval"].IsDefined()) node.KCPInterval = safe_as<int>(singleproxy["plugin-opts"]["interval"]);
                        if(singleproxy["plugin-opts"]["resend"].IsDefined()) node.KCPResend = safe_as<int>(singleproxy["plugin-opts"]["resend"]);
                        if(singleproxy["plugin-opts"]["sockbuf"].IsDefined()) node.KCPSockbuf = safe_as<int>(singleproxy["plugin-opts"]["sockbuf"]);
                        if(singleproxy["plugin-opts"]["smuxver"].IsDefined()) node.KCPSmuxver = safe_as<int>(singleproxy["plugin-opts"]["smuxver"]);
                        if(singleproxy["plugin-opts"]["smuxbuf"].IsDefined()) node.KCPSmuxbuf = safe_as<int>(singleproxy["plugin-opts"]["smuxbuf"]);
                        if(singleproxy["plugin-opts"]["framesize"].IsDefined()) node.KCPFramesize = safe_as<int>(singleproxy["plugin-opts"]["framesize"]);
                        if(singleproxy["plugin-opts"]["streambuf"].IsDefined()) node.KCPStreambuf = safe_as<int>(singleproxy["plugin-opts"]["streambuf"]);
                        if(singleproxy["plugin-opts"]["keepalive"].IsDefined()) node.KCPKeepalive = safe_as<int>(singleproxy["plugin-opts"]["keepalive"]);
                    }
                    break;
                default:
                    break;
                }
            }
            else if(singleproxy["obfs"].IsDefined())
            {
                plugin = "obfs-local";
                singleproxy["obfs"] >>= pluginopts_mode;
                singleproxy["obfs-host"] >>= pluginopts_host;
            }
            else
                plugin.clear();

            switch(hash_(plugin))
            {
            case "simple-obfs"_hash:
            case "obfs-local"_hash:
                pluginopts = "obfs=" + pluginopts_mode;
                pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
                break;
            case "v2ray-plugin"_hash:
                pluginopts = "mode=" + pluginopts_mode + ";" + tls;
                if(!pluginopts_host.empty())
                    pluginopts += "host=" + pluginopts_host + ";";
                if(!path.empty())
                    pluginopts += "path=" + path + ";";
                break;
            case "shadow-tls"_hash:
                if(!pluginopts_host.empty())
                    pluginopts += "host=" + pluginopts_host + ";";
                if(!pluginopts_password.empty())
                    pluginopts += "password=" + pluginopts_password + ";";
                if(!pluginopts_version.empty())
                    pluginopts += "version=" + pluginopts_version + ";";
                break;
            case "gost-plugin"_hash:
                pluginopts = "mode=" + pluginopts_mode + ";" + tls + pluginopts_mux;
                if(!pluginopts_host.empty())
                    pluginopts += "host=" + pluginopts_host + ";";
                if(!path.empty())
                    pluginopts += "path=" + path + ";";
                break;
            case "restls"_hash:
                if(!pluginopts_host.empty())
                    pluginopts += "host=" + pluginopts_host + ";";
                if(!pluginopts_password.empty())
                    pluginopts += "password=" + pluginopts_password + ";";
                break;
            case "jls"_hash:
                pluginopts = "host=" + pluginopts_host + ";";
                if(!user.empty())
                    pluginopts += "username=" + user + ";";
                if(!pluginopts_password.empty())
                    pluginopts += "password=" + pluginopts_password + ";";
                if(!alpnList.empty())
                    pluginopts += "alpn=" + join(alpnList, ",") + ";";
                break;
            }
            //support for go-shadowsocks2
            if(cipher == "AEAD_CHACHA20_POLY1305")
                cipher = "chacha20-ietf-poly1305";
            else if(strFind(cipher, "AEAD"))
            {
                cipher = replaceAllDistinct(replaceAllDistinct(cipher, "AEAD_", ""), "_", "-");
                std::transform(cipher.begin(), cipher.end(), cipher.begin(), ::tolower);
            }
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["skip-cert-verify"].IsDefined())
                scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["udp-over-tcp"].IsDefined())
                udp_over_tcp = safe_as<bool>(singleproxy["udp-over-tcp"]);
            if(singleproxy["client-fingerprint"].IsDefined())
                singleproxy["client-fingerprint"] >>= client_fingerprint;
            if(singleproxy["udp-over-tcp-version"].IsDefined())
                udp_over_tcp_version = safe_as<int>(singleproxy["udp-over-tcp-version"]);
            parseClashSmux(singleproxy["smux"], node);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= ip_version;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);

            ssConstruct(node, group, ps, server, port, password, cipher, plugin, pluginopts, udp, tfo, scv, udp_over_tcp, underlying_proxy, client_fingerprint, udp_over_tcp_version, ip_version, mptcp, node.InterfaceName, node.RoutingMark);
            break;
        case "socks5"_hash:
            group = SOCKS_DEFAULT_GROUP;
            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            if(singleproxy["tls"].IsDefined())
                singleproxy["tls"] >>= tls;
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["skip-cert-verify"].IsDefined())
                scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["fingerprint"].IsDefined())
                singleproxy["fingerprint"] >>= fingerprint;
            if(singleproxy["client-fingerprint"].IsDefined())
                singleproxy["client-fingerprint"] >>= client_fingerprint;
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= ca;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= private_key;
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= ip_version;
            if(!client_fingerprint.empty())
                node.ClientFingerprint = client_fingerprint;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;
            if(singleproxy["sni"].IsDefined())
                singleproxy["sni"] >>= sni;
            if(singleproxy["udp-over-tcp"].IsDefined())
                udp_over_tcp = safe_as<bool>(singleproxy["udp-over-tcp"]);

            socksConstruct(node, group, ps, server, port, user, password, udp, tfo, scv, underlying_proxy, ip_version, tls == "true", fingerprint, ca, private_key, sni);
            break;
        case "ssr"_hash:
            group = SSR_DEFAULT_GROUP;
            singleproxy["cipher"] >>= cipher;
            if(cipher == "dummy") cipher = "none";
            singleproxy["password"] >>= password;
            singleproxy["protocol"] >>= protocol;
            singleproxy["obfs"] >>= obfs;
            if(singleproxy["protocol-param"].IsDefined())
                singleproxy["protocol-param"] >>= protoparam;
            else
                singleproxy["protocolparam"] >>= protoparam;
            if(singleproxy["obfs-param"].IsDefined())
                singleproxy["obfs-param"] >>= obfsparam;
            else
                singleproxy["obfsparam"] >>= obfsparam;
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= ip_version;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);

            ssrConstruct(node, group, ps, server, port, protocol, cipher, obfs, password, obfsparam, protoparam, udp, tfo, scv, underlying_proxy, ip_version, mptcp);
            break;
        case "http"_hash:
            group = HTTP_DEFAULT_GROUP;
            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["tls"] >>= tls;
            if(singleproxy["skip-cert-verify"].IsDefined())
                scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["sni"].IsDefined())
                singleproxy["sni"] >>= sni;
            if(singleproxy["fingerprint"].IsDefined())
                singleproxy["fingerprint"] >>= fingerprint;
            if(singleproxy["client-fingerprint"].IsDefined())
                singleproxy["client-fingerprint"] >>= client_fingerprint;
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= ca;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= private_key;
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= ip_version;
            if(singleproxy["headers"].IsDefined() && singleproxy["headers"].IsMap())
                node.HTTPHeaders = encodeHTTPHeaderMap(singleproxy["headers"]);
            if(!client_fingerprint.empty())
                node.ClientFingerprint = client_fingerprint;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;

            httpConstruct(node, group, ps, server, port, user, password, tls == "true", tfo, scv, tribool(), underlying_proxy, ip_version, fingerprint, ca, private_key, sni);
            break;
        case "trojan"_hash:
            group = TROJAN_DEFAULT_GROUP;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            singleproxy["network"] >>= net;
            if(singleproxy["fingerprint"].IsDefined())
                singleproxy["fingerprint"] >>= fingerprint;
            switch(hash_(net))
            {
            case "grpc"_hash:
                if(singleproxy["grpc-opts"].IsDefined())
                    singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                else if(singleproxy["grpc-service-name"].IsDefined())
                    singleproxy["grpc-service-name"] >>= path;
                if(singleproxy["grpc-opts"]["grpc-user-agent"].IsDefined())
                    singleproxy["grpc-opts"]["grpc-user-agent"] >>= node.GrpcUserAgent;
                if(singleproxy["grpc-opts"]["ping-interval"].IsDefined())
                    node.GrpcPingInterval = safe_as<uint32_t>(singleproxy["grpc-opts"]["ping-interval"]);
                if(singleproxy["grpc-opts"]["max-connections"].IsDefined())
                    node.GrpcMaxConnections = safe_as<uint32_t>(singleproxy["grpc-opts"]["max-connections"]);
                if(singleproxy["grpc-opts"]["min-streams"].IsDefined())
                    node.GrpcMinStreams = safe_as<uint32_t>(singleproxy["grpc-opts"]["min-streams"]);
                if(singleproxy["grpc-opts"]["max-streams"].IsDefined())
                    node.GrpcMaxStreams = safe_as<uint32_t>(singleproxy["grpc-opts"]["max-streams"]);
                break;
            case "ws"_hash:
                if(singleproxy["ws-opts"].IsDefined())
                {
                    path = singleproxy["ws-opts"]["path"].IsDefined() ? safe_as<std::string>( singleproxy["ws-opts"]["path"]) : "/";
                    if(singleproxy["ws-opts"]["headers"].IsDefined())
                    {
                        auto headers = singleproxy["ws-opts"]["headers"];
                        if(headers["Host"].IsDefined())
                            headers["Host"] >>= host;
                        if(headers["Edge"].IsDefined())
                            headers["Edge"] >>= edge;
                        if(headers["v2ray-http-upgrade"].IsDefined())
                        {
                            v2ray_http_upgrade = safe_as<bool>(headers["v2ray-http-upgrade"]);
                            singleproxy["ws-opts"]["headers"].remove("v2ray-http-upgrade");
                        }
                        if(headers["v2ray-http-upgrade-fast-open"].IsDefined())
                        {
                            v2ray_http_upgrade_fast_open = safe_as<bool>(headers["v2ray-http-upgrade-fast-open"]);
                            singleproxy["ws-opts"]["headers"].remove("v2ray-http-upgrade-fast-open");
                        }
                    }
                    if(singleproxy["ws-opts"]["headers"].IsDefined() && singleproxy["ws-opts"]["headers"].IsMap())
                        node.WsHeadersMap = encodeHTTPHeaderMap(singleproxy["ws-opts"]["headers"]);
                    if(singleproxy["ws-opts"]["v2ray-http-upgrade"].IsDefined())
                        v2ray_http_upgrade = safe_as<bool>(singleproxy["ws-opts"]["v2ray-http-upgrade"]);
                    if(singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"].IsDefined())
                        v2ray_http_upgrade_fast_open = safe_as<bool>(singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"]);
                    if(singleproxy["ws-opts"]["early-data-header-name"].IsDefined())
                        node.WsEarlyDataHeaderName = safe_as<std::string>(singleproxy["ws-opts"]["early-data-header-name"]);
                    if(singleproxy["ws-opts"]["max-early-data"].IsDefined())
                        node.WsMaxEarlyData = to_int(safe_as<std::string>(singleproxy["ws-opts"]["max-early-data"]), 0);
                }
                else
                {
                    path = singleproxy["ws-path"].IsDefined() ? safe_as<std::string>(singleproxy["ws-path"]) : "/";
                    singleproxy["ws-headers"]["Host"] >>= host;
                    singleproxy["ws-headers"]["Edge"] >>= edge;
                }
                break;
            default:
                net = "tcp";
                path.clear();
                host.clear();
                break;
            }
            singleproxy["alpn"] >>= alpnList;
            if(singleproxy["client-fingerprint"].IsDefined())
                singleproxy["client-fingerprint"] >>= fp;
            if(singleproxy["ss-opts"].IsDefined())
            {
                if(singleproxy["ss-opts"]["enabled"].IsDefined())
                    node.TrojanSSOpts = safe_as<bool>(singleproxy["ss-opts"]["enabled"]);
                if(singleproxy["ss-opts"]["method"].IsDefined())
                    singleproxy["ss-opts"]["method"] >>= node.TrojanSSMethod;
                if(singleproxy["ss-opts"]["password"].IsDefined())
                    singleproxy["ss-opts"]["password"] >>= node.TrojanSSPassword;
            }
            if(singleproxy["flow"].IsDefined())
                singleproxy["flow"] >>= flow;
            if(singleproxy["flow-show"].IsDefined())
                flow_show = safe_as<bool>(singleproxy["flow-show"]);
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= ca;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= private_key;
             if(singleproxy["reality-opts"].IsDefined())
            {
                if(singleproxy["reality-opts"]["public-key"].IsDefined())
                    singleproxy["reality-opts"]["public-key"] >>= node.PublicKey;
                if(singleproxy["reality-opts"]["short-id"].IsDefined())
                    singleproxy["reality-opts"]["short-id"] >>= node.ShortID;
                if(singleproxy["reality-opts"]["support-x25519mlkem768"].IsDefined())
                    node.SupportX25519Mlkem768 = safe_as<bool>(singleproxy["reality-opts"]["support-x25519mlkem768"]);
                if(singleproxy["reality-opts"]["servername"].IsDefined())
                    singleproxy["reality-opts"]["servername"] >>= node.ServerName;
                if(singleproxy["reality-opts"]["spiderX"].IsDefined())
                    singleproxy["reality-opts"]["spiderX"] >>= node.SpiderX;
                else if(singleproxy["reality-opts"]["spider-x"].IsDefined())
                    singleproxy["reality-opts"]["spider-x"] >>= node.SpiderX;
                else if(singleproxy["reality-opts"]["spx"].IsDefined())
                    singleproxy["reality-opts"]["spx"] >>= node.SpiderX;
            }
            if(!fingerprint.empty())
                node.Fingerprint = fingerprint;
            if(singleproxy["ech-opts"].IsDefined())
            {
                if(singleproxy["ech-opts"]["enable"].IsDefined())
                    node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                if(singleproxy["ech-opts"]["config"].IsDefined())
                    singleproxy["ech-opts"]["config"] >>= node.EchConfig;
                if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                    singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
            }
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(singleproxy["shadow-tls-opts"].IsDefined())
            {
                if(singleproxy["shadow-tls-opts"]["password"].IsDefined())
                    singleproxy["shadow-tls-opts"]["password"] >>= node.ObfsPassword;
                if(singleproxy["shadow-tls-opts"]["version"].IsDefined())
                    node.ObfsVersion = safe_as<uint16_t>(singleproxy["shadow-tls-opts"]["version"]);
            }
            if(singleproxy["restls-opts"].IsDefined())
            {
                if(singleproxy["restls-opts"]["password"].IsDefined())
                    singleproxy["restls-opts"]["password"] >>= node.ObfsPassword;
                if(singleproxy["restls-opts"]["version-hint"].IsDefined())
                    singleproxy["restls-opts"]["version-hint"] >>= node.ObfsVersionHint;
                if(singleproxy["restls-opts"]["restls-script"].IsDefined())
                    singleproxy["restls-opts"]["restls-script"] >>= node.ObfsRestlsScript;
            }
            if(singleproxy["jls-opts"].IsDefined())
            {
                if(singleproxy["jls-opts"]["username"].IsDefined())
                    singleproxy["jls-opts"]["username"] >>= node.ObfsUsername;
                if(singleproxy["jls-opts"]["password"].IsDefined())
                    singleproxy["jls-opts"]["password"] >>= node.ObfsPassword;
            }

            trojanConstruct(node, group, ps, server, port, password, net, host, path, fp, sni, alpnList, true, udp, tfo, scv, tribool(), underlying_proxy, v2ray_http_upgrade, v2ray_http_upgrade_fast_open, flow, flow_show, ca, private_key);
            if(!client_fingerprint.empty())
                node.ClientFingerprint = client_fingerprint;
            break;
        case "snell"_hash:
            group = SNELL_DEFAULT_GROUP;
            singleproxy["psk"] >>= password;
            if(password.empty() && singleproxy["password"].IsDefined())
                singleproxy["password"] >>= password;
            if(singleproxy["obfs-opts"].IsDefined())
            {
                singleproxy["obfs-opts"]["mode"] >>= obfs;
                singleproxy["obfs-opts"]["host"] >>= host;
                if(singleproxy["obfs-opts"]["password"].IsDefined())
                    singleproxy["obfs-opts"]["password"] >>= obfs_password;
                if(singleproxy["obfs-opts"]["version"].IsDefined())
                    snell_obfs_version = safe_as<uint16_t>(singleproxy["obfs-opts"]["version"]);
                if(singleproxy["obfs-opts"]["alpn"].IsDefined() && singleproxy["obfs-opts"]["alpn"].IsSequence())
                {
                    alpnList.clear();
                    for(const auto &v : singleproxy["obfs-opts"]["alpn"])
                        alpnList.push_back(safe_as<std::string>(v));
                }
                if(singleproxy["obfs-opts"]["fingerprint"].IsDefined())
                    singleproxy["obfs-opts"]["fingerprint"] >>= fingerprint;
                if(singleproxy["obfs-opts"]["certificate"].IsDefined())
                    singleproxy["obfs-opts"]["certificate"] >>= snell_obfs_cert;
                if(singleproxy["obfs-opts"]["private-key"].IsDefined())
                    singleproxy["obfs-opts"]["private-key"] >>= snell_obfs_key;
                if(singleproxy["obfs-opts"]["skip-cert-verify"].IsDefined())
                    snell_obfs_cv = safe_as<bool>(singleproxy["obfs-opts"]["skip-cert-verify"]);
                if(singleproxy["obfs-opts"]["name-cert-verify"].IsDefined())
                    singleproxy["obfs-opts"]["name-cert-verify"] >>= node.ObfsNameCertVerify;
                if(singleproxy["obfs-opts"]["version-hint"].IsDefined())
                    singleproxy["obfs-opts"]["version-hint"] >>= node.ObfsVersionHint;
                if(singleproxy["obfs-opts"]["restls-script"].IsDefined())
                    singleproxy["obfs-opts"]["restls-script"] >>= node.ObfsRestlsScript;
                if(singleproxy["obfs-opts"]["force-tls12"].IsDefined())
                    node.ObfsForceTls12 = safe_as<bool>(singleproxy["obfs-opts"]["force-tls12"]);
                if(singleproxy["obfs-opts"]["username"].IsDefined())
                    singleproxy["obfs-opts"]["username"] >>= node.ObfsUsername;
            }
            if(obfs.empty() && singleproxy["obfs"].IsDefined())
                singleproxy["obfs"] >>= obfs;
            if(host.empty() && singleproxy["host"].IsDefined())
                singleproxy["host"] >>= host;
            singleproxy["version"] >>= aid;
            if(singleproxy["client-fingerprint"].IsDefined())
                singleproxy["client-fingerprint"] >>= client_fingerprint;
            if(singleproxy["reuse"].IsDefined())
                node.Reuse = safe_as<bool>(singleproxy["reuse"]);
            singleproxy["mode"] >>= node.SnellMode;
            singleproxy["userkey"] >>= node.SnellUserKey;
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;

            snellConstruct(node, group, ps, server, port, password, obfs, host, to_int(aid, 0), udp, tfo, scv, underlying_proxy, client_fingerprint, obfs_password, snell_obfs_version, alpnList, snell_obfs_cert, snell_obfs_key, snell_obfs_cv, fingerprint);
            break;
        case "wireguard"_hash:
            group = WG_DEFAULT_GROUP;
            singleproxy["public-key"] >>= public_key;
            singleproxy["private-key"] >>= private_key;
            singleproxy["dns"] >>= dns_server;
            singleproxy["mtu"] >>= mtu;
            if(singleproxy["pre-shared-key"].IsDefined())
                singleproxy["pre-shared-key"] >>= password;
            else
                singleproxy["preshared-key"] >>= password;
            singleproxy["ip"] >>= ip;
            singleproxy["ipv6"] >>= ipv6;
            singleproxy["allowed-ips"] >>= wg_allowed_ips;
            singleproxy["reserved"] >>= wg_reserved;
            singleproxy["peers"] >>= wg_peers;
            singleproxy["dialer-proxy"] >>= underlying_proxy;
            if(singleproxy["persistent-keepalive"].IsDefined())
                singleproxy["persistent-keepalive"] >>= keepalive;
            else
                singleproxy["keepalive"] >>= keepalive;
            if(singleproxy["remote-dns-resolve"].IsDefined())
                remote_dns_resolve = safe_as<bool>(singleproxy["remote-dns-resolve"]);
            if(singleproxy["workers"].IsDefined())
                node.Workers = safe_as<int>(singleproxy["workers"]);
            if(singleproxy["refresh-server-ip-interval"].IsDefined())
                node.RefreshServerIPInterval = safe_as<int>(singleproxy["refresh-server-ip-interval"]);
             if(singleproxy["amnezia-wg-option"].IsDefined())
            {
                auto amnezia = singleproxy["amnezia-wg-option"];
                if(amnezia["version"].IsDefined()) amnezia["version"] >>= node.AmneziaVersion;
                if(amnezia["jc"].IsDefined()) amnezia["jc"] >>= node.AmneziaJC;
                if(amnezia["jmin"].IsDefined()) amnezia["jmin"] >>= node.AmneziaJMin;
                if(amnezia["jmax"].IsDefined()) amnezia["jmax"] >>= node.AmneziaJMax;
                if(amnezia["s1"].IsDefined()) amnezia["s1"] >>= node.AmneziaS1;
                if(amnezia["s2"].IsDefined()) amnezia["s2"] >>= node.AmneziaS2;
                if(amnezia["s3"].IsDefined()) amnezia["s3"] >>= node.AmneziaS3;
                if(amnezia["s4"].IsDefined()) amnezia["s4"] >>= node.AmneziaS4;
                if(amnezia["h1"].IsDefined()) amnezia["h1"] >>= node.AmneziaH1;
                if(amnezia["h2"].IsDefined()) amnezia["h2"] >>= node.AmneziaH2;
                if(amnezia["h3"].IsDefined()) amnezia["h3"] >>= node.AmneziaH3;
                if(amnezia["h4"].IsDefined()) amnezia["h4"] >>= node.AmneziaH4;
                if(amnezia["i1"].IsDefined()) amnezia["i1"] >>= node.AmneziaI1;
                if(amnezia["i2"].IsDefined()) amnezia["i2"] >>= node.AmneziaI2;
                if(amnezia["i3"].IsDefined()) amnezia["i3"] >>= node.AmneziaI3;
                if(amnezia["i4"].IsDefined()) amnezia["i4"] >>= node.AmneziaI4;
                if(amnezia["i5"].IsDefined()) amnezia["i5"] >>= node.AmneziaI5;
                if(amnezia["header-protection-key"].IsDefined()) amnezia["header-protection-key"] >>= node.AmneziaHeaderProtectionKey;
                if(amnezia["content-padding-addition"].IsDefined()) amnezia["content-padding-addition"] >>= node.AmneziaContentPaddingAddition;
                if(amnezia["rekey-after-time"].IsDefined()) amnezia["rekey-after-time"] >>= node.AmneziaRekeyAfterTime;
                if(amnezia["rekey-timeout"].IsDefined()) amnezia["rekey-timeout"] >>= node.AmneziaRekeyTimeout;
                if(amnezia["reject-after-time"].IsDefined()) amnezia["reject-after-time"] >>= node.AmneziaRejectAfterTime;
                if(amnezia["keepalive-timeout"].IsDefined()) amnezia["keepalive-timeout"] >>= node.AmneziaKeepaliveTimeout;
                if(amnezia["max-handshake-attempts"].IsDefined()) amnezia["max-handshake-attempts"] >>= node.AmneziaMaxHandshakeAttempts;
                if(amnezia["random-trailers"].IsDefined()) node.AmneziaRandomTrailers = safe_as<bool>(amnezia["random-trailers"]);
                if(amnezia["disable-cookies"].IsDefined()) node.AmneziaDisableCookies = safe_as<bool>(amnezia["disable-cookies"]);
                if(amnezia["j1"].IsDefined()) amnezia["j1"] >>= node.AmneziaJ1;
                if(amnezia["j2"].IsDefined()) amnezia["j2"] >>= node.AmneziaJ2;
                if(amnezia["j3"].IsDefined()) amnezia["j3"] >>= node.AmneziaJ3;
                if(amnezia["itime"].IsDefined()) amnezia["itime"] >>= node.AmneziaItime;
            }
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(singleproxy["ip-stack"].IsDefined() && singleproxy["ip-stack"].IsMap())
            {
                singleproxy["ip-stack"]["mode"] >>= node.IPStackMode;
                singleproxy["ip-stack"]["congestion-controller"] >>= node.IPStackCongestionController;
            }

            wireguardConstruct(node, group, ps, server, port, ip, ipv6, private_key, public_key, password, dns_server, mtu, keepalive, "", "", udp, underlying_proxy, wg_reserved, wg_peers, "", remote_dns_resolve, wg_allowed_ips);
            break;
        case "openvpn"_hash:
            group = OPENVPN_DEFAULT_GROUP;
            singleproxy["proto"] >>= ovpn_proto;
            singleproxy["dev"] >>= ovpn_dev;
            singleproxy["cipher"] >>= ovpn_cipher;
            singleproxy["auth"] >>= ovpn_auth;
            singleproxy["ca"] >>= ovpn_ca;
            singleproxy["cert"] >>= ovpn_cert;
            singleproxy["key"] >>= ovpn_key;
            singleproxy["tls-crypt"] >>= ovpn_tls_crypt;
            if(singleproxy["tls-crypt-v2"].IsDefined())
                singleproxy["tls-crypt-v2"] >>= node.OpenVPNTLSCryptV2;
            if(singleproxy["data-ciphers"].IsDefined() && singleproxy["data-ciphers"].IsSequence())
            {
                for(const auto &v : singleproxy["data-ciphers"])
                    node.OpenVPNDataCiphers.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["data-ciphers-fallback"].IsDefined())
                singleproxy["data-ciphers-fallback"] >>= node.OpenVPNDataCipherFallback;
            singleproxy["comp-lzo"] >>= ovpn_comp_lzo;
            singleproxy["tls-auth"] >>= ovpn_tls_auth;
            singleproxy["key-direction"] >>= ovpn_key_direction;
            singleproxy["handshake-timeout"] >>= ovpn_handshake_timeout;
            if(singleproxy["tran-window"].IsDefined())
                node.OpenVPNTranWindow = safe_as<int>(singleproxy["tran-window"]);
            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["ping"] >>= ovpn_ping;
            singleproxy["ping-restart"] >>= ovpn_ping_restart;
            singleproxy["mtu"] >>= mtu;
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["remote-dns-resolve"].IsDefined())
                remote_dns_resolve = safe_as<bool>(singleproxy["remote-dns-resolve"]);
            if(singleproxy["dns"].IsDefined() && singleproxy["dns"].IsSequence())
            {
                dns_server.clear();
                for(const auto &v : singleproxy["dns"])
                    dns_server.push_back(safe_as<std::string>(v));
            }
            peer_info_map.clear();
            if(singleproxy["peer-info"].IsDefined() && singleproxy["peer-info"].IsMap())
            {
                for(const auto &it : singleproxy["peer-info"])
                    peer_info_map[safe_as<std::string>(it.first)] = safe_as<std::string>(it.second);
            }
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(singleproxy["ip-stack"].IsDefined() && singleproxy["ip-stack"].IsMap())
            {
                singleproxy["ip-stack"]["mode"] >>= node.IPStackMode;
                singleproxy["ip-stack"]["congestion-controller"] >>= node.IPStackCongestionController;
            }

            openvpnConstruct(node, group, ps, server, port, ovpn_proto, ovpn_dev, ovpn_cipher, ovpn_auth, ovpn_ca, ovpn_cert, ovpn_key, ovpn_tls_crypt, mtu, udp, underlying_proxy, remote_dns_resolve, dns_server, peer_info_map, user, password, ovpn_comp_lzo, to_int(ovpn_ping), to_int(ovpn_ping_restart), ovpn_tls_auth, ovpn_key_direction, to_int(ovpn_handshake_timeout));
            break;
        case "ssh"_hash:
            group = SSH_DEFAULT_GROUP;
            node.Type = ProxyType::SSH;
            node.Group = group;
            node.Remark = ps;
            node.Hostname = server;
            node.Port = to_int(port);
            node.UnderlyingProxy = underlying_proxy;
            singleproxy["username"] >>= node.Username;
            singleproxy["password"] >>= node.Password;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= node.SSHPrivateKey;
            else if(singleproxy["privateKey"].IsDefined())
                singleproxy["privateKey"] >>= node.SSHPrivateKey;
            if(singleproxy["private-key-passphrase"].IsDefined())
                singleproxy["private-key-passphrase"] >>= node.SSHPrivateKeyPassphrase;
            else if(singleproxy["privateKeyPassphrase"].IsDefined())
                singleproxy["privateKeyPassphrase"] >>= node.SSHPrivateKeyPassphrase;
            if(singleproxy["host-key"].IsDefined() && singleproxy["host-key"].IsSequence())
            {
                for(const auto &v : singleproxy["host-key"])
                    node.SSHHostKey.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["host-key-algorithms"].IsDefined() && singleproxy["host-key-algorithms"].IsSequence())
            {
                for(const auto &v : singleproxy["host-key-algorithms"])
                    node.SSHHostKeyAlgorithms.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["mptcp"].IsDefined())
                node.MPTCP = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(!tfo.is_undef())
                node.TCPFastOpen = tfo;
            break;
        case "hysteria"_hash:
            group = HYSTERIA_DEFAULT_GROUP;
            singleproxy["ports"] >>= ports;
            singleproxy["protocol"] >>= protocol;
            singleproxy["obfs-protocol"] >>= obfs_protocol;
            singleproxy["up"] >>= up;
            singleproxy["up-speed"] >>= up_speed;
            singleproxy["down"] >>= down;
            singleproxy["down-speed"] >>= down_speed;
            singleproxy["auth"] >>= auth;
            singleproxy["auth-str"] >>= auth_str;
            if(auth_str.empty())
                singleproxy["auth_str"] >>= auth_str;
            singleproxy["obfs"] >>= obfs;
            singleproxy["sni"] >>= sni;
            singleproxy["fingerprint"] >>= fingerprint;
            singleproxy["alpn"] >>= alpnList;
            singleproxy["ca"] >>= ca;
            singleproxy["ca-str"] >>= ca_str;
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= node.Certificate;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= node.CertificateKey;
            if(singleproxy["ech-opts"].IsDefined())
            {
                if(singleproxy["ech-opts"]["enable"].IsDefined())
                    node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                if(singleproxy["ech-opts"]["config"].IsDefined())
                    singleproxy["ech-opts"]["config"] >>= node.EchConfig;
                if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                    singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
            }
            singleproxy["recv-window-conn"] >>= recv_window_conn;
            singleproxy["recv-window"] >>= recv_window;
            singleproxy["disable-mtu-discovery"] >>= disable_mtu_discovery;
            singleproxy["hop-interval"] >>= hop_interval;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;

            hysteriaConstruct(node, group, ps, server, port, ports, protocol, obfs_protocol, up, up_speed, down, down_speed, auth, auth_str, obfs, sni, fingerprint, ca, ca_str, recv_window_conn, recv_window, disable_mtu_discovery, hop_interval, alpnList, "", tfo, scv, underlying_proxy);
            break;
        case "hysteria2"_hash:
            group = HYSTERIA2_DEFAULT_GROUP;
            singleproxy["ports"] >>= ports;
            singleproxy["up"] >>= up;
            singleproxy["down"] >>= down;
            singleproxy["password"] >>= password;
            if (password.empty())
                singleproxy["auth"] >>= password;
            singleproxy["auth"] >>= auth;
            singleproxy["obfs"] >>= obfs;
            singleproxy["obfs-password"] >>= obfs_password;
            singleproxy["gecko-password"] >>= node.GeckoPassword;
            if(singleproxy["bbr-profile"].IsDefined())
                singleproxy["bbr-profile"] >>= node.BBRProfile;
            else if(singleproxy["bbrProfile"].IsDefined())
                singleproxy["bbrProfile"] >>= node.BBRProfile;
            singleproxy["sni"] >>= sni;
            singleproxy["fingerprint"] >>= fingerprint;
            if (singleproxy["alpn"].IsSequence())
            {
                singleproxy["alpn"] >>= alpnList;
            }
            else
            {
                singleproxy["alpn"] >>= alpn;
                if(!alpn.empty())
                    alpnList.push_back(alpn);
            }
            singleproxy["ca"] >>= ca;
            singleproxy["ca-str"] >>= ca_str;
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= node.Certificate;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= node.CertificateKey;
            singleproxy["cwnd"] >>= cwnd;
            singleproxy["hop-interval"] >>= hop_interval;
            singleproxy["udp-mtu"] >>= udp_mtu;
            singleproxy["obfs-min-packet-size"] >>= obfs_min_packet_size;
            singleproxy["obfs-max-packet-size"] >>= obfs_max_packet_size;
            if(singleproxy["ech-opts"].IsDefined())
            {
                if(singleproxy["ech-opts"]["enable"].IsDefined())
                    ech_enable = safe_as<std::string>(singleproxy["ech-opts"]["enable"]);
                if(singleproxy["ech-opts"]["config"].IsDefined())
                    singleproxy["ech-opts"]["config"] >>= ech_config;
                if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                    singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
            }
            if(singleproxy["realm-opts"].IsDefined())
            {
                const auto &realm_opts = singleproxy["realm-opts"];
                if(realm_opts["enable"].IsDefined())
                    realm_enable = safe_as<bool>(realm_opts["enable"]);
                realm_opts["server-url"] >>= realm_server_url;
                realm_opts["token"] >>= realm_token;
                realm_opts["realm-id"] >>= realm_id;
                if(realm_opts["stun-servers"].IsSequence())
                {
                    for(const auto &item : realm_opts["stun-servers"])
                        realm_stun_servers.push_back(safe_as<std::string>(item));
                }
                realm_opts["sni"] >>= realm_sni;
                if(realm_opts["skip-cert-verify"].IsDefined())
                    realm_skip_cert_verify = safe_as<bool>(realm_opts["skip-cert-verify"]);
                realm_opts["fingerprint"] >>= realm_fingerprint;
                realm_opts["certificate"] >>= realm_certificate;
                realm_opts["private-key"] >>= realm_private_key;
                if(realm_opts["alpn"].IsSequence())
                {
                    for(const auto &item : realm_opts["alpn"])
                        realm_alpn_list.push_back(safe_as<std::string>(item));
                }
                else
                {
                    realm_opts["alpn"] >>= realm_alpn;
                    if(!realm_alpn.empty())
                        realm_alpn_list.push_back(realm_alpn);
                }
            }
            singleproxy["initial-stream-receive-window"] >>= initial_stream_receive_window;
            singleproxy["max-stream-receive-window"] >>= max_stream_receive_window;
            singleproxy["initial-connection-receive-window"] >>= initial_connection_receive_window;
            singleproxy["max-connection-receive-window"] >>= max_connection_receive_window;
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["skip-cert-verify"].IsDefined())
                scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;

            hysteria2Construct(node, group, ps, server, port, ports, up, down, password, auth, obfs, obfs_password, sni, fingerprint, ca, ca_str, cwnd, hop_interval, ech_enable, ech_config, initial_stream_receive_window, max_stream_receive_window, initial_connection_receive_window, max_connection_receive_window, udp, tfo, scv, underlying_proxy, alpnList, to_int(obfs_min_packet_size), to_int(obfs_max_packet_size), to_int(udp_mtu), realm_enable, realm_server_url, realm_token, realm_id, realm_stun_servers, realm_sni, realm_skip_cert_verify, realm_fingerprint, realm_certificate, realm_private_key, realm_alpn_list);
            break;
        case "vless"_hash:
            vless_udp = tribool();
            group = VLESS_DEFAULT_GROUP;
            singleproxy["uuid"] >>= id;
            sni = singleproxy["sni"].IsDefined() ? safe_as<std::string>(singleproxy["sni"]) : safe_as<std::string>(singleproxy["servername"]);
            net = singleproxy["network"].IsDefined() ? safe_as<std::string>(singleproxy["network"]) : "tcp";
            singleproxy["alpn"] >>= alpnList;
            singleproxy["client-fingerprint"] >>= fp;
            singleproxy["fingerprint"] >>= fingerprint;
            singleproxy["flow"] >>= flow;
            if(singleproxy["flow-show"].IsDefined())
                flow_show = safe_as<bool>(singleproxy["flow-show"]);
            if(singleproxy["skip-cert-verify"].IsDefined())
                scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= ca;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= private_key;
            switch(hash_(net))
            {
                case "tcp"_hash:
                case "http"_hash:
                    if(singleproxy["http-opts"].IsDefined())
                    {
                        if(singleproxy["http-opts"]["method"].IsDefined())
                            singleproxy["http-opts"]["method"] >>= node.HTTPOptsMethod;
                        if(singleproxy["http-opts"]["path"].IsSequence() && singleproxy["http-opts"]["path"].size() > 0)
                        {
                            for(const auto &item : singleproxy["http-opts"]["path"])
                                node.HTTPOptsPaths.push_back(safe_as<std::string>(item));
                            path = node.HTTPOptsPaths[0];
                        }
                        if(singleproxy["http-opts"]["headers"].IsDefined() && singleproxy["http-opts"]["headers"]["Host"].IsSequence() && singleproxy["http-opts"]["headers"]["Host"].size() > 0)
                            singleproxy["http-opts"]["headers"]["Host"][0] >>= host;
                        if(singleproxy["http-opts"]["headers"].IsDefined() && singleproxy["http-opts"]["headers"].IsMap())
                            node.HTTPOptsHeaders = encodeHTTPHeaderMap(singleproxy["http-opts"]["headers"]);
                    }
                    edge.clear();
                    break;
                case "ws"_hash:
                    if(singleproxy["ws-opts"].IsDefined())
                    {
                        path = singleproxy["ws-opts"]["path"].IsDefined() ? safe_as<std::string>( singleproxy["ws-opts"]["path"]) : "/";
                        if(singleproxy["ws-opts"]["headers"].IsDefined())
                        {
                            auto headers = singleproxy["ws-opts"]["headers"];
                            if(headers["Host"].IsDefined())
                                headers["Host"] >>= host;
                            if(headers["Edge"].IsDefined())
                                headers["Edge"] >>= edge;
                        }
                        if(singleproxy["ws-opts"]["early-data-header-name"].IsDefined())
                            node.WsEarlyDataHeaderName = safe_as<std::string>(singleproxy["ws-opts"]["early-data-header-name"]);
                        if(singleproxy["ws-opts"]["max-early-data"].IsDefined())
                            node.WsMaxEarlyData = to_int(safe_as<std::string>(singleproxy["ws-opts"]["max-early-data"]), 0);
                        if(singleproxy["ws-opts"]["v2ray-http-upgrade"].IsDefined())
                            v2ray_http_upgrade = safe_as<bool>(singleproxy["ws-opts"]["v2ray-http-upgrade"]);
                        if(singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"].IsDefined())
                            v2ray_http_upgrade_fast_open = safe_as<bool>(singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"]);
                        if(singleproxy["ws-opts"]["headers"].IsDefined() && singleproxy["ws-opts"]["headers"].IsMap())
                            node.WsHeadersMap = encodeHTTPHeaderMap(singleproxy["ws-opts"]["headers"]);
                    }
                    else{
                        path = singleproxy["ws-path"].IsDefined() ? safe_as<std::string>(singleproxy["ws-path"]) : "/";
                        if(singleproxy["ws-headers"].IsDefined() && singleproxy["ws-headers"]["Host"].IsDefined())
                            singleproxy["ws-headers"]["Host"] >>= host;
                        if(singleproxy["ws-headers"].IsDefined() && singleproxy["ws-headers"]["Edge"].IsDefined())
                            singleproxy["ws-headers"]["Edge"] >>= edge;
                    }
                    break;
                case "h2"_hash:
                    singleproxy["h2-opts"]["path"] >>= path;
                    if(singleproxy["h2-opts"]["host"].IsSequence() && singleproxy["h2-opts"]["host"].size() > 0)
                    {
                        for(const auto &item : singleproxy["h2-opts"]["host"])
                            node.H2Hosts.push_back(safe_as<std::string>(item));
                        host = node.H2Hosts[0];
                    }
                    edge.clear();
                    break;
                case "xhttp"_hash:
                    if(singleproxy["xhttp-opts"].IsDefined())
                    {
                        if(singleproxy["xhttp-opts"]["path"].IsDefined())
                            singleproxy["xhttp-opts"]["path"] >>= path;
                        else
                            path = "/";
                        if(singleproxy["xhttp-opts"]["host"].IsDefined())
                            singleproxy["xhttp-opts"]["host"] >>= host;
                        else if(singleproxy["xhttp-opts"]["headers"].IsDefined() && singleproxy["xhttp-opts"]["headers"]["Host"].IsDefined())
                            singleproxy["xhttp-opts"]["headers"]["Host"] >>= host;
                        if(singleproxy["xhttp-opts"]["headers"].IsDefined() && singleproxy["xhttp-opts"]["headers"].IsMap())
                            node.XHTTPHeaders = encodeHTTPHeaderMap(singleproxy["xhttp-opts"]["headers"]);
                        if(singleproxy["xhttp-opts"]["mode"].IsDefined())
                            singleproxy["xhttp-opts"]["mode"] >>= mode;
                        if(singleproxy["xhttp-opts"]["no-grpc-header"].IsDefined())
                            node.XHTTPNoGRPCHeader = safe_as<bool>(singleproxy["xhttp-opts"]["no-grpc-header"]);
                        if(singleproxy["xhttp-opts"]["x-padding-bytes"].IsDefined())
                            singleproxy["xhttp-opts"]["x-padding-bytes"] >>= node.XHTTPXPaddingBytes;
                        if(singleproxy["xhttp-opts"]["x-padding-obfs-mode"].IsDefined())
                            node.XHTTPXPaddingObfsMode = safe_as<bool>(singleproxy["xhttp-opts"]["x-padding-obfs-mode"]);
                        if(singleproxy["xhttp-opts"]["x-padding-key"].IsDefined())
                            singleproxy["xhttp-opts"]["x-padding-key"] >>= node.XHTTPXPaddingKey;
                        if(singleproxy["xhttp-opts"]["x-padding-header"].IsDefined())
                            singleproxy["xhttp-opts"]["x-padding-header"] >>= node.XHTTPXPaddingHeader;
                        if(singleproxy["xhttp-opts"]["x-padding-placement"].IsDefined())
                            singleproxy["xhttp-opts"]["x-padding-placement"] >>= node.XHTTPXPaddingPlacement;
                        if(singleproxy["xhttp-opts"]["x-padding-method"].IsDefined())
                            singleproxy["xhttp-opts"]["x-padding-method"] >>= node.XHTTPXPaddingMethod;
                        if(singleproxy["xhttp-opts"]["uplink-http-method"].IsDefined())
                            singleproxy["xhttp-opts"]["uplink-http-method"] >>= node.XHTTPUplinkHTTPMethod;
                        if(singleproxy["xhttp-opts"]["session-placement"].IsDefined())
                            singleproxy["xhttp-opts"]["session-placement"] >>= node.XHTTPSessionPlacement;
                        if(singleproxy["xhttp-opts"]["session-key"].IsDefined())
                            singleproxy["xhttp-opts"]["session-key"] >>= node.XHTTPSessionKey;
                        if(singleproxy["xhttp-opts"]["session-table"].IsDefined())
                            singleproxy["xhttp-opts"]["session-table"] >>= node.XHTTPSessionTable;
                        if(singleproxy["xhttp-opts"]["session-length"].IsDefined())
                            singleproxy["xhttp-opts"]["session-length"] >>= node.XHTTPSessionLength;
                        if(singleproxy["xhttp-opts"]["seq-placement"].IsDefined())
                            singleproxy["xhttp-opts"]["seq-placement"] >>= node.XHTTPSeqPlacement;
                        if(singleproxy["xhttp-opts"]["seq-key"].IsDefined())
                            singleproxy["xhttp-opts"]["seq-key"] >>= node.XHTTPSeqKey;
                        if(singleproxy["xhttp-opts"]["uplink-data-placement"].IsDefined())
                            singleproxy["xhttp-opts"]["uplink-data-placement"] >>= node.XHTTPUplinkDataPlacement;
                        if(singleproxy["xhttp-opts"]["uplink-data-key"].IsDefined())
                            singleproxy["xhttp-opts"]["uplink-data-key"] >>= node.XHTTPUplinkDataKey;
                        if(singleproxy["xhttp-opts"]["uplink-chunk-size"].IsDefined())
                            singleproxy["xhttp-opts"]["uplink-chunk-size"] >>= node.XHTTPUplinkChunkSize;
                        if(singleproxy["xhttp-opts"]["sc-max-each-post-bytes"].IsDefined())
                            singleproxy["xhttp-opts"]["sc-max-each-post-bytes"] >>= node.XHTTPScMaxEachPostBytes;
                        else if(singleproxy["xhttp-opts"]["scMaxEachPostBytes"].IsDefined())
                            singleproxy["xhttp-opts"]["scMaxEachPostBytes"] >>= node.XHTTPScMaxEachPostBytes;
                        if(singleproxy["xhttp-opts"]["sc-max-buffered-posts"].IsDefined())
                            singleproxy["xhttp-opts"]["sc-max-buffered-posts"] >>= node.XHTTPScMaxBufferedPosts;
                        else if(singleproxy["xhttp-opts"]["scMaxBufferedPosts"].IsDefined())
                            singleproxy["xhttp-opts"]["scMaxBufferedPosts"] >>= node.XHTTPScMaxBufferedPosts;
                        if(singleproxy["xhttp-opts"]["sc-min-posts-interval-ms"].IsDefined())
                            singleproxy["xhttp-opts"]["sc-min-posts-interval-ms"] >>= node.XHTTPScMinPostsIntervalMs;
                        else if(singleproxy["xhttp-opts"]["scMinPostsIntervalMs"].IsDefined())
                            singleproxy["xhttp-opts"]["scMinPostsIntervalMs"] >>= node.XHTTPScMinPostsIntervalMs;
                        if(singleproxy["xhttp-opts"]["reuse-settings"].IsDefined())
                        {
                            auto reuse = singleproxy["xhttp-opts"]["reuse-settings"];
                            if(reuse["max-connections"].IsDefined())
                                reuse["max-connections"] >>= node.XHTTPReuseMaxConnections;
                            else if(reuse["maxConnections"].IsDefined())
                                reuse["maxConnections"] >>= node.XHTTPReuseMaxConnections;
                            if(reuse["max-concurrency"].IsDefined())
                                reuse["max-concurrency"] >>= node.XHTTPReuseMaxConcurrency;
                            else if(reuse["maxConcurrency"].IsDefined())
                                reuse["maxConcurrency"] >>= node.XHTTPReuseMaxConcurrency;
                            if(reuse["c-max-reuse-times"].IsDefined())
                                reuse["c-max-reuse-times"] >>= node.XHTTPReuseCMaxReuseTimes;
                            else if(reuse["cMaxReuseTimes"].IsDefined())
                                reuse["cMaxReuseTimes"] >>= node.XHTTPReuseCMaxReuseTimes;
                            if(reuse["h-max-request-times"].IsDefined())
                                reuse["h-max-request-times"] >>= node.XHTTPReuseHMaxRequestTimes;
                            else if(reuse["hMaxRequestTimes"].IsDefined())
                                reuse["hMaxRequestTimes"] >>= node.XHTTPReuseHMaxRequestTimes;
                            if(reuse["h-max-reusable-secs"].IsDefined())
                                reuse["h-max-reusable-secs"] >>= node.XHTTPReuseHMaxReusableSecs;
                            else if(reuse["hMaxReusableSecs"].IsDefined())
                                reuse["hMaxReusableSecs"] >>= node.XHTTPReuseHMaxReusableSecs;
                            if(reuse["h-keep-alive-period"].IsDefined())
                                node.XHTTPReuseHKeepAlivePeriod = safe_as<uint32_t>(reuse["h-keep-alive-period"]);
                            else if(reuse["hKeepAlivePeriod"].IsDefined())
                                node.XHTTPReuseHKeepAlivePeriod = safe_as<uint32_t>(reuse["hKeepAlivePeriod"]);
                        }
                        else if(singleproxy["xhttp-opts"]["xmux"].IsDefined())
                        {
                            auto reuse = singleproxy["xhttp-opts"]["xmux"];
                            if(reuse["max-connections"].IsDefined())
                                reuse["max-connections"] >>= node.XHTTPReuseMaxConnections;
                            else if(reuse["maxConnections"].IsDefined())
                                reuse["maxConnections"] >>= node.XHTTPReuseMaxConnections;
                            if(reuse["max-concurrency"].IsDefined())
                                reuse["max-concurrency"] >>= node.XHTTPReuseMaxConcurrency;
                            else if(reuse["maxConcurrency"].IsDefined())
                                reuse["maxConcurrency"] >>= node.XHTTPReuseMaxConcurrency;
                            if(reuse["c-max-reuse-times"].IsDefined())
                                reuse["c-max-reuse-times"] >>= node.XHTTPReuseCMaxReuseTimes;
                            else if(reuse["cMaxReuseTimes"].IsDefined())
                                reuse["cMaxReuseTimes"] >>= node.XHTTPReuseCMaxReuseTimes;
                            if(reuse["h-max-request-times"].IsDefined())
                                reuse["h-max-request-times"] >>= node.XHTTPReuseHMaxRequestTimes;
                            else if(reuse["hMaxRequestTimes"].IsDefined())
                                reuse["hMaxRequestTimes"] >>= node.XHTTPReuseHMaxRequestTimes;
                            if(reuse["h-max-reusable-secs"].IsDefined())
                                reuse["h-max-reusable-secs"] >>= node.XHTTPReuseHMaxReusableSecs;
                            else if(reuse["hMaxReusableSecs"].IsDefined())
                                reuse["hMaxReusableSecs"] >>= node.XHTTPReuseHMaxReusableSecs;
                            if(reuse["h-keep-alive-period"].IsDefined())
                                node.XHTTPReuseHKeepAlivePeriod = safe_as<uint32_t>(reuse["h-keep-alive-period"]);
                            else if(reuse["hKeepAlivePeriod"].IsDefined())
                                node.XHTTPReuseHKeepAlivePeriod = safe_as<uint32_t>(reuse["hKeepAlivePeriod"]);
                        }
                        else
                        {
                            // Compatibility: parse legacy flat reuse fields under xhttp-opts.
                            if(singleproxy["xhttp-opts"]["max-connections"].IsDefined())
                                singleproxy["xhttp-opts"]["max-connections"] >>= node.XHTTPReuseMaxConnections;
                            if(singleproxy["xhttp-opts"]["max-concurrency"].IsDefined())
                                singleproxy["xhttp-opts"]["max-concurrency"] >>= node.XHTTPReuseMaxConcurrency;
                            if(singleproxy["xhttp-opts"]["c-max-reuse-times"].IsDefined())
                                singleproxy["xhttp-opts"]["c-max-reuse-times"] >>= node.XHTTPReuseCMaxReuseTimes;
                            if(singleproxy["xhttp-opts"]["h-max-request-times"].IsDefined())
                                singleproxy["xhttp-opts"]["h-max-request-times"] >>= node.XHTTPReuseHMaxRequestTimes;
                            if(singleproxy["xhttp-opts"]["h-max-reusable-secs"].IsDefined())
                                singleproxy["xhttp-opts"]["h-max-reusable-secs"] >>= node.XHTTPReuseHMaxReusableSecs;
                            if(singleproxy["xhttp-opts"]["h-keep-alive-period"].IsDefined())
                                node.XHTTPReuseHKeepAlivePeriod = safe_as<uint32_t>(singleproxy["xhttp-opts"]["h-keep-alive-period"]);
                            else if(singleproxy["xhttp-opts"]["hKeepAlivePeriod"].IsDefined())
                                node.XHTTPReuseHKeepAlivePeriod = safe_as<uint32_t>(singleproxy["xhttp-opts"]["hKeepAlivePeriod"]);
                        }
                        if(singleproxy["xhttp-opts"]["max-receive-buffer-per-stream"].IsDefined())
                            node.XHTTPMaxReceiveBufferPerStream = safe_as<uint32_t>(singleproxy["xhttp-opts"]["max-receive-buffer-per-stream"]);
                        if(singleproxy["xhttp-opts"]["download-settings"].IsDefined())
                        {
                            auto download = singleproxy["xhttp-opts"]["download-settings"];
                            if(download["max-receive-buffer-per-stream"].IsDefined())
                                node.XHTTPDownloadMaxReceiveBufferPerStream = safe_as<int>(download["max-receive-buffer-per-stream"]);
                            if(download["path"].IsDefined())
                                download["path"] >>= node.XHTTPDownloadPath;
                            if(download["host"].IsDefined())
                                download["host"] >>= node.XHTTPDownloadHost;
                            else if(download["headers"].IsDefined() && download["headers"]["Host"].IsDefined())
                                download["headers"]["Host"] >>= node.XHTTPDownloadHost;
                            if(download["headers"].IsDefined() && download["headers"].IsMap())
                                node.XHTTPDownloadHeaders = encodeHTTPHeaderMap(download["headers"]);
                            if(download["reuse-settings"].IsDefined())
                            {
                                auto reuse = download["reuse-settings"];
                                if(reuse["max-connections"].IsDefined())
                                    reuse["max-connections"] >>= node.XHTTPDownloadReuseMaxConnections;
                                else if(reuse["maxConnections"].IsDefined())
                                    reuse["maxConnections"] >>= node.XHTTPDownloadReuseMaxConnections;
                                if(reuse["max-concurrency"].IsDefined())
                                    reuse["max-concurrency"] >>= node.XHTTPDownloadReuseMaxConcurrency;
                                else if(reuse["maxConcurrency"].IsDefined())
                                    reuse["maxConcurrency"] >>= node.XHTTPDownloadReuseMaxConcurrency;
                                if(reuse["c-max-reuse-times"].IsDefined())
                                    reuse["c-max-reuse-times"] >>= node.XHTTPDownloadReuseCMaxReuseTimes;
                                else if(reuse["cMaxReuseTimes"].IsDefined())
                                    reuse["cMaxReuseTimes"] >>= node.XHTTPDownloadReuseCMaxReuseTimes;
                                if(reuse["h-max-request-times"].IsDefined())
                                    reuse["h-max-request-times"] >>= node.XHTTPDownloadReuseHMaxRequestTimes;
                                else if(reuse["hMaxRequestTimes"].IsDefined())
                                    reuse["hMaxRequestTimes"] >>= node.XHTTPDownloadReuseHMaxRequestTimes;
                                if(reuse["h-max-reusable-secs"].IsDefined())
                                    reuse["h-max-reusable-secs"] >>= node.XHTTPDownloadReuseHMaxReusableSecs;
                                else if(reuse["hMaxReusableSecs"].IsDefined())
                                    reuse["hMaxReusableSecs"] >>= node.XHTTPDownloadReuseHMaxReusableSecs;
                                if(reuse["h-keep-alive-period"].IsDefined())
                                    node.XHTTPDownloadReuseHKeepAlivePeriod = safe_as<uint32_t>(reuse["h-keep-alive-period"]);
                                else if(reuse["hKeepAlivePeriod"].IsDefined())
                                    node.XHTTPDownloadReuseHKeepAlivePeriod = safe_as<uint32_t>(reuse["hKeepAlivePeriod"]);
                            }
                            else if(download["xmux"].IsDefined())
                            {
                                // Compatibility: parse legacy xmux object under download-settings.
                                auto reuse = download["xmux"];
                                if(reuse["max-connections"].IsDefined())
                                    reuse["max-connections"] >>= node.XHTTPDownloadReuseMaxConnections;
                                else if(reuse["maxConnections"].IsDefined())
                                    reuse["maxConnections"] >>= node.XHTTPDownloadReuseMaxConnections;
                                if(reuse["max-concurrency"].IsDefined())
                                    reuse["max-concurrency"] >>= node.XHTTPDownloadReuseMaxConcurrency;
                                else if(reuse["maxConcurrency"].IsDefined())
                                    reuse["maxConcurrency"] >>= node.XHTTPDownloadReuseMaxConcurrency;
                                if(reuse["c-max-reuse-times"].IsDefined())
                                    reuse["c-max-reuse-times"] >>= node.XHTTPDownloadReuseCMaxReuseTimes;
                                else if(reuse["cMaxReuseTimes"].IsDefined())
                                    reuse["cMaxReuseTimes"] >>= node.XHTTPDownloadReuseCMaxReuseTimes;
                                if(reuse["h-max-request-times"].IsDefined())
                                    reuse["h-max-request-times"] >>= node.XHTTPDownloadReuseHMaxRequestTimes;
                                else if(reuse["hMaxRequestTimes"].IsDefined())
                                    reuse["hMaxRequestTimes"] >>= node.XHTTPDownloadReuseHMaxRequestTimes;
                                if(reuse["h-max-reusable-secs"].IsDefined())
                                    reuse["h-max-reusable-secs"] >>= node.XHTTPDownloadReuseHMaxReusableSecs;
                                else if(reuse["hMaxReusableSecs"].IsDefined())
                                    reuse["hMaxReusableSecs"] >>= node.XHTTPDownloadReuseHMaxReusableSecs;
                                if(reuse["h-keep-alive-period"].IsDefined())
                                    node.XHTTPDownloadReuseHKeepAlivePeriod = safe_as<uint32_t>(reuse["h-keep-alive-period"]);
                                else if(reuse["hKeepAlivePeriod"].IsDefined())
                                    node.XHTTPDownloadReuseHKeepAlivePeriod = safe_as<uint32_t>(reuse["hKeepAlivePeriod"]);
                            }
                            else
                            {
                                // Compatibility: parse legacy flat reuse fields under download-settings.
                                if(download["max-connections"].IsDefined())
                                    download["max-connections"] >>= node.XHTTPDownloadReuseMaxConnections;
                                if(download["max-concurrency"].IsDefined())
                                    download["max-concurrency"] >>= node.XHTTPDownloadReuseMaxConcurrency;
                                if(download["c-max-reuse-times"].IsDefined())
                                    download["c-max-reuse-times"] >>= node.XHTTPDownloadReuseCMaxReuseTimes;
                                if(download["h-max-request-times"].IsDefined())
                                    download["h-max-request-times"] >>= node.XHTTPDownloadReuseHMaxRequestTimes;
                                if(download["h-max-reusable-secs"].IsDefined())
                                    download["h-max-reusable-secs"] >>= node.XHTTPDownloadReuseHMaxReusableSecs;
                                if(download["h-keep-alive-period"].IsDefined())
                                    node.XHTTPDownloadReuseHKeepAlivePeriod = safe_as<uint32_t>(download["h-keep-alive-period"]);
                                else if(download["hKeepAlivePeriod"].IsDefined())
                                    node.XHTTPDownloadReuseHKeepAlivePeriod = safe_as<uint32_t>(download["hKeepAlivePeriod"]);
                            }
                            if(download["server"].IsDefined())
                                download["server"] >>= node.XHTTPDownloadServer;
                            if(download["port"].IsDefined())
                                node.XHTTPDownloadPort = static_cast<uint16_t>(safe_as<int>(download["port"]));
                            if(download["tls"].IsDefined())
                                node.XHTTPDownloadTLS = safe_as<bool>(download["tls"]);
                            if(download["alpn"].IsDefined() && download["alpn"].IsSequence())
                                download["alpn"] >>= node.XHTTPDownloadALPN;
                            if(download["ech-opts"].IsDefined())
                            {
                                if(download["ech-opts"]["enable"].IsDefined())
                                    node.XHTTPDownloadECHEnable = safe_as<bool>(download["ech-opts"]["enable"]);
                                if(download["ech-opts"]["config"].IsDefined())
                                    download["ech-opts"]["config"] >>= node.XHTTPDownloadECHConfig;
                                if(download["ech-opts"]["query-server-name"].IsDefined())
                                    download["ech-opts"]["query-server-name"] >>= node.XHTTPDownloadECHQueryServerName;
                            }
                            if(download["reality-opts"].IsDefined())
                            {
                                if(download["reality-opts"]["public-key"].IsDefined())
                                    download["reality-opts"]["public-key"] >>= node.XHTTPDownloadRealityPublicKey;
                                if(download["reality-opts"]["short-id"].IsDefined())
                                    download["reality-opts"]["short-id"] >>= node.XHTTPDownloadRealityShortID;
                                if(download["reality-opts"]["support-x25519mlkem768"].IsDefined())
                                    node.XHTTPDownloadRealitySupportX25519Mlkem768 = safe_as<bool>(download["reality-opts"]["support-x25519mlkem768"]);
                                if(download["reality-opts"]["spiderX"].IsDefined())
                                    download["reality-opts"]["spiderX"] >>= node.XHTTPDownloadRealitySpiderX;
                                else if(download["reality-opts"]["spider-x"].IsDefined())
                                    download["reality-opts"]["spider-x"] >>= node.XHTTPDownloadRealitySpiderX;
                                else if(download["reality-opts"]["spx"].IsDefined())
                                    download["reality-opts"]["spx"] >>= node.XHTTPDownloadRealitySpiderX;
                            }
                            if(download["skip-cert-verify"].IsDefined())
                                node.XHTTPDownloadSkipCertVerify = safe_as<bool>(download["skip-cert-verify"]);
                            if(download["name-cert-verify"].IsDefined())
                                download["name-cert-verify"] >>= node.XHTTPDownloadNameCertVerify;
                            if(download["fingerprint"].IsDefined())
                                download["fingerprint"] >>= node.XHTTPDownloadFingerprint;
                            if(download["certificate"].IsDefined())
                                download["certificate"] >>= node.XHTTPDownloadCertificate;
                            if(download["private-key"].IsDefined())
                                download["private-key"] >>= node.XHTTPDownloadPrivateKey;
                            if(download["servername"].IsDefined())
                                download["servername"] >>= node.XHTTPDownloadServerName;
                            if(download["client-fingerprint"].IsDefined())
                                download["client-fingerprint"] >>= node.XHTTPDownloadClientFingerprint;
                        }
                    }
                    else
                    {
                        path = "/";
                    }
                    edge.clear();
                    break;
                case "grpc"_hash:
                    singleproxy["servername"] >>= host;
                    if(singleproxy["grpc-opts"].IsDefined())
                        singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                    else if(singleproxy["grpc-service-name"].IsDefined())
                        singleproxy["grpc-service-name"] >>= path;
                    if(!path.empty())
                        node.GrpcServiceName = path;
                    singleproxy["grpc-opts"]["grpc-mode"] >>= mode;
                    if(singleproxy["grpc-opts"]["grpc-user-agent"].IsDefined())
                        singleproxy["grpc-opts"]["grpc-user-agent"] >>= node.GrpcUserAgent;
                    if(singleproxy["grpc-opts"]["ping-interval"].IsDefined())
                        node.GrpcPingInterval = safe_as<uint32_t>(singleproxy["grpc-opts"]["ping-interval"]);
                    if(singleproxy["grpc-opts"]["max-connections"].IsDefined())
                        node.GrpcMaxConnections = safe_as<uint32_t>(singleproxy["grpc-opts"]["max-connections"]);
                    if(singleproxy["grpc-opts"]["min-streams"].IsDefined())
                        node.GrpcMinStreams = safe_as<uint32_t>(singleproxy["grpc-opts"]["min-streams"]);
                    if(singleproxy["grpc-opts"]["max-streams"].IsDefined())
                        node.GrpcMaxStreams = safe_as<uint32_t>(singleproxy["grpc-opts"]["max-streams"]);
                    edge.clear();
                    break;
                case "quic"_hash:
                    singleproxy["quic-opts"]["security"] >>= host;
                    singleproxy["quic-opts"]["key"] >>= path;
                    break;
                default:
                    continue;
            }
            tls = safe_as<std::string>(singleproxy["tls"]) == "true" ? "tls" : "";
            if(singleproxy["reality-opts"].IsDefined())
            {
                if(singleproxy["reality-opts"]["servername"].IsDefined())
                    singleproxy["reality-opts"]["servername"] >>= sni;
                singleproxy["reality-opts"]["public-key"] >>= public_key;
                singleproxy["reality-opts"]["short-id"] >>= short_id;
                if(singleproxy["reality-opts"]["support-x25519mlkem768"].IsDefined())
                    node.SupportX25519Mlkem768 = safe_as<bool>(singleproxy["reality-opts"]["support-x25519mlkem768"]);
                if(singleproxy["reality-opts"]["spiderX"].IsDefined())
                    singleproxy["reality-opts"]["spiderX"] >>= spider_x;
                else if(singleproxy["reality-opts"]["spider-x"].IsDefined())
                    singleproxy["reality-opts"]["spider-x"] >>= spider_x;
                else if(singleproxy["reality-opts"]["spx"].IsDefined())
                    singleproxy["reality-opts"]["spx"] >>= spider_x;
            }
            if(singleproxy["ech-opts"].IsDefined())
            {
                if(singleproxy["ech-opts"]["enable"].IsDefined())
                    node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                if(singleproxy["ech-opts"]["config"].IsDefined())
                    singleproxy["ech-opts"]["config"] >>= node.EchConfig;
                if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                    singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
            }
            singleproxy["packet-encoding"] >>= packet_encoding;
            if(singleproxy["udp"].IsDefined())
                vless_udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["fast-open"].IsDefined())
                tfo = safe_as<std::string>(singleproxy["fast-open"]);
            else if(singleproxy["tfo"].IsDefined())
                tfo = safe_as<std::string>(singleproxy["tfo"]);
            if(singleproxy["encryption"].IsDefined())
                singleproxy["encryption"] >>= encryption;
            if(encryption.empty())
                encryption = "none";
            if(singleproxy["shadow-tls-opts"].IsDefined())
            {
                if(singleproxy["shadow-tls-opts"]["password"].IsDefined())
                    singleproxy["shadow-tls-opts"]["password"] >>= node.ObfsPassword;
                if(singleproxy["shadow-tls-opts"]["version"].IsDefined())
                    node.ObfsVersion = safe_as<uint16_t>(singleproxy["shadow-tls-opts"]["version"]);
            }
            if(singleproxy["restls-opts"].IsDefined())
            {
                if(singleproxy["restls-opts"]["password"].IsDefined())
                    singleproxy["restls-opts"]["password"] >>= node.ObfsPassword;
                if(singleproxy["restls-opts"]["version-hint"].IsDefined())
                    singleproxy["restls-opts"]["version-hint"] >>= node.ObfsVersionHint;
                if(singleproxy["restls-opts"]["restls-script"].IsDefined())
                    singleproxy["restls-opts"]["restls-script"] >>= node.ObfsRestlsScript;
            }
            if(singleproxy["jls-opts"].IsDefined())
            {
                if(singleproxy["jls-opts"]["username"].IsDefined())
                    singleproxy["jls-opts"]["username"] >>= node.ObfsUsername;
                if(singleproxy["jls-opts"]["password"].IsDefined())
                    singleproxy["jls-opts"]["password"] >>= node.ObfsPassword;
            }
            if(singleproxy["packet-addr"].IsDefined())
                packet_addr_enabled = safe_as<bool>(singleproxy["packet-addr"]);
            if(singleproxy["xudp"].IsDefined())
                xudp_enabled = safe_as<bool>(singleproxy["xudp"]);
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;

            vlessConstruct(node, VLESS_DEFAULT_GROUP, ps, server, port, type, id, net, "", flow, mode, path, host, "", tls, public_key, short_id, fingerprint, sni, alpnList, packet_encoding, encryption, vless_udp, tfo, scv, tribool(), "", v2ray_http_upgrade, v2ray_http_upgrade_fast_open, tribool(packet_addr_enabled), tribool(xudp_enabled), ca, private_key, spider_x, fp);
            break;
        case "masque"_hash:
            group = MASQUE_DEFAULT_GROUP;
            singleproxy["private-key"] >>= private_key;
            singleproxy["public-key"] >>= public_key;
            singleproxy["ip"] >>= ip;
            singleproxy["ipv6"] >>= ipv6;
            singleproxy["sni"] >>= sni;
            singleproxy["mtu"] >>= mtu;
            singleproxy["network"] >>= net;
            singleproxy["cwnd"] >>= cwnd;
            if(singleproxy["bbr-profile"].IsDefined())
                singleproxy["bbr-profile"] >>= node.BBRProfile;
            else if(singleproxy["bbrProfile"].IsDefined())
                singleproxy["bbrProfile"] >>= node.BBRProfile;
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["dialer-proxy"].IsDefined())
                singleproxy["dialer-proxy"] >>= underlying_proxy;
            if(singleproxy["remote-dns-resolve"].IsDefined())
                remote_dns_resolve = safe_as<bool>(singleproxy["remote-dns-resolve"]);
            if(singleproxy["dns"].IsDefined() && singleproxy["dns"].IsSequence())
            {
                dns_server.clear();
                for(auto v : singleproxy["dns"])
                    dns_server.push_back(safe_as<std::string>(v));
            }
            singleproxy["congestion-controller"] >>= congestion_controller;
            if(singleproxy["uri"].IsDefined())
                singleproxy["uri"] >>= node.MasqueURI;
            if(singleproxy["handshake-timeout"].IsDefined())
                node.HandshakeTimeout = safe_as<uint32_t>(singleproxy["handshake-timeout"]);
            if(singleproxy["skip-cert-verify"].IsDefined())
                node.AllowInsecure = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;
            if(singleproxy["ip-stack"].IsDefined() && singleproxy["ip-stack"].IsMap())
            {
                singleproxy["ip-stack"]["mode"] >>= node.IPStackMode;
                singleproxy["ip-stack"]["congestion-controller"] >>= node.IPStackCongestionController;
            }

            masqueConstruct(node, group, ps, server, port, private_key, public_key, ip, ipv6, mtu, net, udp, underlying_proxy, remote_dns_resolve, dns_server, congestion_controller, sni, cwnd);
            break;
        case "tuic"_hash:
            group = TUIC_DEFAULT_GROUP;
            singleproxy["token"] >>= token;
            singleproxy["uuid"] >>= uuid;
            singleproxy["password"] >>= password;
            singleproxy["ip"] >>= ip;
            singleproxy["heartbeat-interval"] >>= heartbeat_interval;
            if(heartbeat_interval.empty())
                singleproxy["heartbeat_interval"] >>= heartbeat_interval;
            if (singleproxy["alpn"].IsSequence())
                singleproxy["alpn"][0] >>= alpn;
            else
                singleproxy["alpn"] >>= alpn;
            if(singleproxy["sni"].IsDefined())
                singleproxy["sni"] >>= sni;
            else if(singleproxy["servername"].IsDefined())
                singleproxy["servername"] >>= sni;
            singleproxy["disable-sni"] >>= disable_sni;
            singleproxy["reduce-rtt"] >>= reduce_rtt;
            singleproxy["request-timeout"] >>= request_timeout;
            singleproxy["udp-relay-mode"] >>= udp_relay_mode;
            singleproxy["congestion-controller"] >>= congestion_controller;
            if(singleproxy["bbr-profile"].IsDefined())
                singleproxy["bbr-profile"] >>= node.BBRProfile;
            else if(singleproxy["bbrProfile"].IsDefined())
                singleproxy["bbrProfile"] >>= node.BBRProfile;
            singleproxy["cwnd"] >>= cwnd;
            singleproxy["max-udp-relay-packet-size"] >>= max_udp_relay_packet_size;
            singleproxy["max-open-streams"] >>= max_open_streams;
            singleproxy["fast-open"] >>= fast_open;
            singleproxy["version"] >>= version;
            if(singleproxy["skip-cert-verify"].IsDefined())
                scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["fingerprint"].IsDefined())
                singleproxy["fingerprint"] >>= node.Fingerprint;
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= node.Certificate;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= node.CertificateKey;
            if(singleproxy["udp-over-stream"].IsDefined())
                udp_over_stream = safe_as<bool>(singleproxy["udp-over-stream"]);
            if(singleproxy["udp-over-stream-version"].IsDefined())
                udp_over_stream_version = safe_as<int>(singleproxy["udp-over-stream-version"]);
            if(singleproxy["recv-window-conn"].IsDefined())
                singleproxy["recv-window-conn"] >>= recv_window_conn;
            if(singleproxy["recv-window"].IsDefined())
                singleproxy["recv-window"] >>= recv_window;
            if(singleproxy["disable-mtu-discovery"].IsDefined())
                disable_mtu_discovery_flag = safe_as<bool>(singleproxy["disable-mtu-discovery"]);
            if(singleproxy["max-datagram-frame-size"].IsDefined())
                singleproxy["max-datagram-frame-size"] >>= max_datagram_frame_size;
            if(singleproxy["ech-opts"].IsDefined())
            {
                if(singleproxy["ech-opts"]["enable"].IsDefined())
                    node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                if(singleproxy["ech-opts"]["config"].IsDefined())
                    singleproxy["ech-opts"]["config"] >>= node.EchConfig;
                if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                    singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
            }

            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;

            TUICConstruct(node, group, ps, server, port, uuid, password, ip, heartbeat_interval, alpn, disable_sni, reduce_rtt, request_timeout, udp_relay_mode, congestion_controller, max_udp_relay_packet_size, max_open_streams, sni, fast_open, token, version, tfo, scv, underlying_proxy, udp_over_stream, udp_over_stream_version, cwnd, recv_window_conn, recv_window, disable_mtu_discovery_flag, max_datagram_frame_size);
            break;
        case "gost-relay"_hash:
            group = GOST_RELAY_DEFAULT_GROUP;
            singleproxy["sni"] >>= sni;
            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            if(singleproxy["tls"].IsDefined())
                tls = safe_as<bool>(singleproxy["tls"]) ? "true" : "false";
            if(singleproxy["mux"].IsDefined())
                node.SmuxEnabled = safe_as<bool>(singleproxy["mux"]);
            if(singleproxy["forward"].IsDefined())
                node.GostRelayForward = safe_as<bool>(singleproxy["forward"]);
            if(singleproxy["ws"].IsDefined())
                node.GostRelayWS = safe_as<bool>(singleproxy["ws"]);
            if(singleproxy["ws-opts"].IsDefined())
            {
                singleproxy["ws-opts"]["path"] >>= node.GostRelayWSPath;
                if(singleproxy["ws-opts"]["headers"].IsDefined())
                    node.GostRelayWSHeaders = encodeHTTPHeaderMap(singleproxy["ws-opts"]["headers"]);
            }
            if(singleproxy["fingerprint"].IsDefined())
                singleproxy["fingerprint"] >>= fingerprint;
            if(singleproxy["client-fingerprint"].IsDefined())
                singleproxy["client-fingerprint"] >>= client_fingerprint;
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= ca;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= private_key;
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;

            gostRelayConstruct(node, group, ps, server, port, user, password, tls == "true", sni, fingerprint, client_fingerprint, ca, private_key, udp, tfo, scv, underlying_proxy);
            break;
        case "anytls"_hash:
            group = ANYTLS_DEFAULT_GROUP;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            singleproxy["alpn"] >>= alpnList;
            singleproxy["fingerprint"] >>= fingerprint;
            if(singleproxy["client-fingerprint"].IsDefined())
                singleproxy["client-fingerprint"] >>= node.ClientFingerprint;
            if(singleproxy["skip-cert-verify"].IsDefined())
                scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= node.Certificate;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= node.CertificateKey;
            if(singleproxy["ech-opts"].IsDefined())
            {
                if(singleproxy["ech-opts"]["enable"].IsDefined())
                    node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                if(singleproxy["ech-opts"]["config"].IsDefined())
                    singleproxy["ech-opts"]["config"] >>= node.EchConfig;
                if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                    singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
            }
            if(singleproxy["idle-session-check-interval"].IsDefined())
                singleproxy["idle-session-check-interval"] >>= idle_session_check_interval;
            if(singleproxy["idle-session-timeout"].IsDefined())
                singleproxy["idle-session-timeout"] >>= idle_session_timeout;
            if(singleproxy["min-idle-session"].IsDefined())
                singleproxy["min-idle-session"] >>= min_idle_session;
            if(singleproxy["client-metadata"].IsDefined())
                singleproxy["client-metadata"] >>= node.ClientMetadata;
            if(singleproxy["padding-scheme"].IsDefined())
                singleproxy["padding-scheme"] >>= multiplexing;
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= ip_version;
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["reuse"].IsDefined())
                reuse = safe_as<bool>(singleproxy["reuse"]);
            if(singleproxy["disable-reuse"].IsDefined())
            {
                node.DisableReuse = safe_as<bool>(singleproxy["disable-reuse"]);
                if(node.DisableReuse.get())
                    reuse = false;
                else
                    reuse = true;
            }
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;
            if(singleproxy["shadow-tls-opts"].IsDefined())
            {
                if(singleproxy["shadow-tls-opts"]["password"].IsDefined())
                    singleproxy["shadow-tls-opts"]["password"] >>= node.ObfsPassword;
                if(singleproxy["shadow-tls-opts"]["version"].IsDefined())
                    node.ObfsVersion = safe_as<uint16_t>(singleproxy["shadow-tls-opts"]["version"]);
            }
            if(singleproxy["restls-opts"].IsDefined())
            {
                if(singleproxy["restls-opts"]["password"].IsDefined())
                    singleproxy["restls-opts"]["password"] >>= node.ObfsPassword;
                if(singleproxy["restls-opts"]["version-hint"].IsDefined())
                    singleproxy["restls-opts"]["version-hint"] >>= node.ObfsVersionHint;
                if(singleproxy["restls-opts"]["restls-script"].IsDefined())
                    singleproxy["restls-opts"]["restls-script"] >>= node.ObfsRestlsScript;
            }
            if(singleproxy["jls-opts"].IsDefined())
            {
                if(singleproxy["jls-opts"]["username"].IsDefined())
                    singleproxy["jls-opts"]["username"] >>= node.ObfsUsername;
                if(singleproxy["jls-opts"]["password"].IsDefined())
                    singleproxy["jls-opts"]["password"] >>= node.ObfsPassword;
            }

            anyTLSConstruct(node, ANYTLS_DEFAULT_GROUP, ps, server, port, password, sni, alpnList, fingerprint, idle_session_check_interval, idle_session_timeout, min_idle_session, tfo, scv, tribool(), underlying_proxy, multiplexing, ip_version, reuse, udp);
            break;
        case "naive"_hash:
            group = NAIVE_DEFAULT_GROUP;
            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            singleproxy["protocol"] >>= naive_protocol;
            if(singleproxy["extra-headers"].IsDefined())
            {
                if(singleproxy["extra-headers"].IsMap())
                {
                    // mihomo expects "Header: value\r\n...", but a YAML map is also accepted here.
                    for(const auto &header : singleproxy["extra-headers"])
                    {
                        std::string key = safe_as<std::string>(header.first);
                        if(key.empty())
                            continue;
                        std::string value;
                        if(header.second.IsSequence())
                            for(const auto &item : header.second)
                                value += (value.empty() ? "" : ", ") + safe_as<std::string>(item);
                        else
                            value = safe_as<std::string>(header.second);
                        if(!naive_extra_headers.empty())
                            naive_extra_headers += "\r\n";
                        naive_extra_headers += key + ": " + value;
                    }
                }
                else
                    singleproxy["extra-headers"] >>= naive_extra_headers;
            }
            if(singleproxy["insecure-concurrency"].IsDefined())
                naive_insecure_concurrency = safe_as<int>(singleproxy["insecure-concurrency"]);
            if(singleproxy["idle-timeout"].IsDefined())
                naive_idle_timeout = safe_as<uint32_t>(singleproxy["idle-timeout"]);
            if(singleproxy["tunnel-timeout"].IsDefined())
                naive_tunnel_timeout = safe_as<uint32_t>(singleproxy["tunnel-timeout"]);
            if(singleproxy["ca"].IsDefined())
                singleproxy["ca"] >>= ca;
            else if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= ca;
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["udp-over-tcp"].IsDefined())
                udp_over_tcp = safe_as<bool>(singleproxy["udp-over-tcp"]);
            if(singleproxy["udp-over-tcp-version"].IsDefined())
                udp_over_tcp_version = safe_as<int>(singleproxy["udp-over-tcp-version"]);
            if(singleproxy["skip-cert-verify"].IsDefined())
                scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["ech-opts"].IsDefined())
            {
                if(singleproxy["ech-opts"]["enable"].IsDefined())
                    node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                if(singleproxy["ech-opts"]["config"].IsDefined())
                    singleproxy["ech-opts"]["config"] >>= node.EchConfig;
                if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                    singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
            }
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= ip_version;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            naiveConstruct(node, group, ps, server, port, user, password, sni, naive_protocol, naive_insecure_concurrency, naive_extra_headers, naive_idle_timeout, naive_tunnel_timeout, udp, tfo, scv, underlying_proxy);
            if(!ca.empty())
                node.Ca = ca;
            if(!udp_over_tcp.is_undef())
                node.UDPoverTCP = udp_over_tcp;
            if(udp_over_tcp_version > 0)
                node.UDPOverTCPVersion = udp_over_tcp_version;
            if(!ip_version.empty())
                node.IPVersion = ip_version;
            if(!mptcp.is_undef())
                node.MPTCP = mptcp;
            break;
        case "tsubasa"_hash:
            group = TSUBASA_DEFAULT_GROUP;
            singleproxy["password"] >>= password;
            if(singleproxy["ports"].IsDefined())
                singleproxy["ports"] >>= node.TsubasaPorts;
            if(!node.TsubasaPorts.empty())
            {
                // mihomo always takes ports[0] as the effective port (cbfc624);
                // NewUnsignedRanges normalizes ',' to '/' before splitting
                std::string first = node.TsubasaPorts;
                string_size cut = first.find_first_of(",-/");
                if(cut != first.npos)
                    first = first.substr(0, cut);
                first = trim(first);
                int first_port = 0;
                if(tsubasaParseLinkPort(first, first_port))
                    port = std::to_string(first_port);
            }
            tsubasaConstruct(node, group, ps, server, port, password, udp, tfo, scv, underlying_proxy);
            if(singleproxy["servers"].IsDefined() && singleproxy["servers"].IsSequence())
            {
                for(const auto &v : singleproxy["servers"])
                    node.TsubasaServers.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["also"].IsDefined() && singleproxy["also"].IsSequence())
            {
                for(const auto &v : singleproxy["also"])
                    node.TsubasaAlso.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["calibrate-sizes"].IsDefined() && singleproxy["calibrate-sizes"].IsSequence())
            {
                for(const auto &v : singleproxy["calibrate-sizes"])
                    node.TsubasaCalibrateSizes.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["keepalive"].IsDefined())
                singleproxy["keepalive"] >>= node.TsubasaKeepAlive;
            if(singleproxy["hop"].IsDefined())
                singleproxy["hop"] >>= node.TsubasaHop;
            if(singleproxy["hello"].IsDefined())
                singleproxy["hello"] >>= node.TsubasaHello;
            if(singleproxy["window"].IsDefined())
                singleproxy["window"] >>= node.TsubasaWindow;
            if(singleproxy["policy"].IsDefined())
                singleproxy["policy"] >>= node.TsubasaPolicy;
            if(singleproxy["mtu"].IsDefined())
                node.TsubasaMTU = safe_as<int>(singleproxy["mtu"]);
            if(singleproxy["conn-window"].IsDefined())
                singleproxy["conn-window"] >>= node.TsubasaConnWindow;
            if(singleproxy["stream-window"].IsDefined())
                singleproxy["stream-window"] >>= node.TsubasaStreamWindow;
            if(singleproxy["stream-send-buffer"].IsDefined())
                singleproxy["stream-send-buffer"] >>= node.TsubasaStreamSendBuffer;
            if(singleproxy["max-rate"].IsDefined())
                singleproxy["max-rate"] >>= node.TsubasaMaxRate;
            if(singleproxy["tail-repair"].IsDefined())
                node.TsubasaTailRepair = safe_as<bool>(singleproxy["tail-repair"]);
            if(singleproxy["reorder"].IsDefined())
                node.TsubasaReorder = safe_as<bool>(singleproxy["reorder"]);
            if(singleproxy["reorder-hold"].IsDefined())
                singleproxy["reorder-hold"] >>= node.TsubasaReorderHold;
            if(singleproxy["reorder-depth"].IsDefined())
                node.TsubasaReorderDepth = safe_as<int>(singleproxy["reorder-depth"]);
            if(singleproxy["fec-gen"].IsDefined())
                node.TsubasaFECGen = safe_as<int>(singleproxy["fec-gen"]);
            if(singleproxy["fec-min"].IsDefined())
                node.TsubasaFECMin = safe_as<int>(singleproxy["fec-min"]);
            if(singleproxy["fec-max"].IsDefined())
                node.TsubasaFECMax = safe_as<int>(singleproxy["fec-max"]);
            if(singleproxy["fec-flush"].IsDefined())
                singleproxy["fec-flush"] >>= node.TsubasaFECFlush;
            if(singleproxy["fec-adapt"].IsDefined())
                singleproxy["fec-adapt"] >>= node.TsubasaFECAdapt;
            if(singleproxy["fec-target"].IsDefined())
                singleproxy["fec-target"] >>= node.TsubasaFECTarget;
            if(singleproxy["calibrate"].IsDefined())
                node.TsubasaCalibrate = safe_as<bool>(singleproxy["calibrate"]);
            if(singleproxy["calibrate-min"].IsDefined())
                node.TsubasaCalibrateMin = safe_as<int>(singleproxy["calibrate-min"]);
            if(singleproxy["calibrate-max"].IsDefined())
                node.TsubasaCalibrateMax = safe_as<int>(singleproxy["calibrate-max"]);
            if(singleproxy["calibrate-repeat"].IsDefined())
                node.TsubasaCalibrateRepeat = safe_as<int>(singleproxy["calibrate-repeat"]);
            if(singleproxy["calibrate-timeout"].IsDefined())
                singleproxy["calibrate-timeout"] >>= node.TsubasaCalibrateTimeout;
            if(singleproxy["calibrate-interval"].IsDefined())
                singleproxy["calibrate-interval"] >>= node.TsubasaCalibrateInterval;
            if(singleproxy["pmtu"].IsDefined())
                node.TsubasaPMTU = safe_as<bool>(singleproxy["pmtu"]);
            if(singleproxy["paths"].IsDefined())
                node.TsubasaPaths = safe_as<int>(singleproxy["paths"]);
            if(singleproxy["fec"].IsDefined())
                node.TsubasaFEC = safe_as<bool>(singleproxy["fec"]);
            if(singleproxy["harq"].IsDefined())
                node.TsubasaHARQ = safe_as<bool>(singleproxy["harq"]);
            if(singleproxy["cc"].IsDefined())
                node.TsubasaCC = safe_as<bool>(singleproxy["cc"]);
            if(singleproxy["obfs"].IsDefined())
                node.TsubasaObfs = safe_as<bool>(singleproxy["obfs"]);
            if(singleproxy["obfs-prefix"].IsDefined())
                singleproxy["obfs-prefix"] >>= node.TsubasaObfsPrefix;
            if(singleproxy["autotune"].IsDefined())
                singleproxy["autotune"] >>= node.TsubasaAutotune;
            if(singleproxy["look"].IsDefined())
                singleproxy["look"] >>= node.TsubasaLook;
            if(singleproxy["look-name"].IsDefined())
                singleproxy["look-name"] >>= node.TsubasaLookName;
            if(singleproxy["rests"].IsDefined())
                node.TsubasaRests = safe_as<bool>(singleproxy["rests"]);
            if(singleproxy["renew-flows"].IsDefined())
                node.TsubasaRenewFlows = safe_as<bool>(singleproxy["renew-flows"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= ip_version;
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(!ip_version.empty())
                node.IPVersion = ip_version;
            break;
        case "shadow-quic"_hash:
            group = SHADOWQUIC_DEFAULT_GROUP;
            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            singleproxy["alpn"] >>= alpnList;
            singleproxy["quic-versions"] >>= quic_versions;
            if(singleproxy["udp-over-stream"].IsDefined())
                udp_over_stream = safe_as<bool>(singleproxy["udp-over-stream"]);
            if(singleproxy["zero-rtt"].IsDefined())
                zero_rtt = safe_as<bool>(singleproxy["zero-rtt"]);
            singleproxy["keep-alive-interval"] >>= keep_alive_interval;
            singleproxy["congestion-controller"] >>= congestion_controller;
            singleproxy["cwnd"] >>= cwnd;
            singleproxy["bbr-profile"] >>= bbr_profile;
            singleproxy["recv-window-conn"] >>= recv_window_conn;
            singleproxy["recv-window"] >>= recv_window;
            if(singleproxy["disable-mtu-discovery"].IsDefined())
                disable_mtu_discovery_flag = safe_as<bool>(singleproxy["disable-mtu-discovery"]);
            singleproxy["max-datagram-frame-size"] >>= max_datagram_frame_size;
            singleproxy["max-open-streams"] >>= max_open_streams;
            if(singleproxy["skip-cert-verify"].IsDefined())
                scv = safe_as<bool>(singleproxy["skip-cert-verify"]);
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            singleproxy["up"] >>= up;
            singleproxy["down"] >>= down;
            if(!up.empty()) node.Up = up;
            if(!down.empty()) node.Down = down;

            shadowQuicConstruct(node, SHADOWQUIC_DEFAULT_GROUP, ps, server, port, user, password, sni, alpnList, quic_versions, congestion_controller, cwnd, bbr_profile, recv_window_conn, recv_window, max_open_streams, max_datagram_frame_size, keep_alive_interval, udp_over_stream, zero_rtt, disable_mtu_discovery_flag, udp, tfo, scv, underlying_proxy);
            break;
        case "mieru"_hash:
            group = MIERU_DEFAULT_GROUP;
            singleproxy["password"] >>= password;
            singleproxy["username"] >>= user;
            singleproxy["port-range"] >>= ports;
            if(!singleproxy["multiplexing"].IsNull())
                singleproxy["multiplexing"] >>= multiplexing;
            transfer_protocol = "TCP";
            if(!singleproxy["transport"].IsNull())
                singleproxy["transport"] >>= transfer_protocol;
            if(singleproxy["port-range"].IsDefined())
                singleproxy["port-range"] >>= port_range;
            if(singleproxy["handshake-mode"].IsDefined())
                singleproxy["handshake-mode"] >>= handshake_mode;
            if(singleproxy["traffic-pattern"].IsDefined())
                singleproxy["traffic-pattern"] >>= traffic_pattern;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;

            mieruConstruct(node, MIERU_DEFAULT_GROUP, ps, port, password, server, ports, user, multiplexing, transfer_protocol, udp, tfo, scv, tribool(), underlying_proxy, port_range, handshake_mode, traffic_pattern);
            break;
        case "sudoku"_hash:
            group = SUDOKU_DEFAULT_GROUP;
            singleproxy["key"] >>= key;
            singleproxy["aead-method"] >>= aead;
            singleproxy["padding-min"] >>= padding_min;
            singleproxy["padding-max"] >>= padding_max;
            if(singleproxy["padding-rate"].IsDefined())
                singleproxy["padding-rate"] >>= padding_rate;
            singleproxy["table-type"] >>= ascii;
            singleproxy["server-key"] >>= server_key;
            singleproxy["udp-mode"] >>= udp_mode;
            if(singleproxy["conns"].IsDefined())
                singleproxy["conns"] >>= conns;
            // Old field names (backward compatibility)
            singleproxy["http-mask"] >>= http_mask;
            singleproxy["http-mask-mode"] >>= http_mask_mode;
            singleproxy["http-mask-tls"] >>= http_mask_tls;
            singleproxy["http-mask-host"] >>= http_mask_host;
            singleproxy["http-mask-multiplex"] >>= http_mask_multiplex;
            if(singleproxy["disable-http-mask"].IsDefined())
                singleproxy["disable-http-mask"] >>= disable_http_mask;
            if(singleproxy["path-root"].IsDefined())
                singleproxy["path-root"] >>= path_root;
            // New httpmask object overrides legacy fields. This matches mihomo's option merge order.
            if(singleproxy["httpmask"].IsDefined())
            {
                const auto& httpmask = singleproxy["httpmask"];
                http_mask.clear();
                disable_http_mask.clear();
                http_mask_tls.clear();
                http_mask_host.clear();
                http_mask_multiplex.clear();
                if(httpmask["disable"].IsDefined())
                    httpmask["disable"] >>= disable_http_mask;
                if(httpmask["mode"].IsDefined())
                    httpmask["mode"] >>= http_mask_mode;
                if(httpmask["tls"].IsDefined())
                    httpmask["tls"] >>= http_mask_tls;
                if(httpmask["host"].IsDefined())
                    httpmask["host"] >>= http_mask_host;
                if(httpmask["path-root"].IsDefined())
                    httpmask["path-root"] >>= path_root;
                if(httpmask["multiplex"].IsDefined())
                    httpmask["multiplex"] >>= http_mask_multiplex;
            }
            if(singleproxy["handshake-timeout"].IsDefined())
                singleproxy["handshake-timeout"] >>= handshake_timeout;
            singleproxy["custom-table"] >>= custom_table;
            if(singleproxy["custom-tables"].IsDefined())
            {
                for(uint32_t k = 0; k < singleproxy["custom-tables"].size(); k++)
                {
                    std::string t;
                    singleproxy["custom-tables"][k] >>= t;
                    custom_tables.emplace_back(t);
                }
            }
            singleproxy["enable-pure-downlink"] >>= enable_pure_downlink;
            // New top-level multiplex field (http-mask-multiplex overrides when set)
            if(singleproxy["multiplex"].IsDefined() && http_mask_multiplex.empty())
                singleproxy["multiplex"] >>= http_mask_multiplex;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;

            sudokuConstruct(node, group, ps, server, port, key, aead, padding_min, padding_max, padding_rate, ascii, http_mask, http_mask_mode, http_mask_tls, http_mask_host, http_mask_multiplex, enable_pure_downlink, disable_http_mask, path_root, handshake_timeout, custom_table, custom_tables, server_key, udp_mode, conns, underlying_proxy);
            break;
        case "trusttunnel"_hash:
            group = TRUSTTUNNEL_DEFAULT_GROUP;
            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            if (singleproxy["alpn"].IsSequence()) {
                for(uint32_t k = 0; k < singleproxy["alpn"].size(); k++)
                {
                    std::string alpn_item;
                    singleproxy["alpn"][k] >>= alpn_item;
                    alpnList.emplace_back(alpn_item);
                }
            }
            singleproxy["client-fingerprint"] >>= client_fingerprint;
            if(singleproxy["health-check"].IsDefined())
                health_check = safe_as<bool>(singleproxy["health-check"]);
            if(singleproxy["quic"].IsDefined())
                quic = safe_as<bool>(singleproxy["quic"]);
            singleproxy["congestion-controller"] >>= congestion_controller;
            if(singleproxy["bbr-profile"].IsDefined())
                singleproxy["bbr-profile"] >>= node.BBRProfile;
            else if(singleproxy["bbrProfile"].IsDefined())
                singleproxy["bbrProfile"] >>= node.BBRProfile;
            singleproxy["cwnd"] >>= cwnd;
            if(singleproxy["fingerprint"].IsDefined())
                singleproxy["fingerprint"] >>= node.Fingerprint;
            if(singleproxy["certificate"].IsDefined())
                singleproxy["certificate"] >>= node.Certificate;
            if(singleproxy["private-key"].IsDefined())
                singleproxy["private-key"] >>= node.CertificateKey;
            if(singleproxy["ech-opts"].IsDefined())
            {
                if(singleproxy["ech-opts"]["enable"].IsDefined())
                    node.EchEnable = safe_as<bool>(singleproxy["ech-opts"]["enable"]);
                if(singleproxy["ech-opts"]["config"].IsDefined())
                    singleproxy["ech-opts"]["config"] >>= node.EchConfig;
                if(singleproxy["ech-opts"]["query-server-name"].IsDefined())
                    singleproxy["ech-opts"]["query-server-name"] >>= node.EchQueryServerName;
            }
            if(singleproxy["max-connections"].IsDefined())
                node.GrpcMaxConnections = safe_as<uint32_t>(singleproxy["max-connections"]);
            if(singleproxy["min-streams"].IsDefined())
                node.GrpcMinStreams = safe_as<uint32_t>(singleproxy["min-streams"]);
            if(singleproxy["max-streams"].IsDefined())
                node.GrpcMaxStreams = safe_as<uint32_t>(singleproxy["max-streams"]);
            if(singleproxy["name-cert-verify"].IsDefined())
                singleproxy["name-cert-verify"] >>= node.NameCertVerify;
            if(singleproxy["mptcp"].IsDefined())
                mptcp = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;

            trusttunnelConstruct(node, group, ps, server, port, user, password, sni, alpnList, client_fingerprint, health_check, udp, scv, quic, congestion_controller, underlying_proxy);
            break;
        case "tailscale"_hash:
            group = TAILSCALE_DEFAULT_GROUP;
            node.Type = ProxyType::Tailscale;
            node.Group = group;
            node.Remark = ps;
            node.Hostname = server;
            node.Port = to_int(port);
            node.UnderlyingProxy = underlying_proxy;
            singleproxy["hostname"] >>= node.Hostname;
            singleproxy["auth-key"] >>= node.TailscaleAuthKey;
            singleproxy["control-url"] >>= node.TailscaleControlURL;
            singleproxy["state-dir"] >>= node.TailscaleStateDir;
            if(singleproxy["ephemeral"].IsDefined())
                node.TailscaleEphemeral = safe_as<bool>(singleproxy["ephemeral"]);
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            node.UDP = udp;
            if(singleproxy["accept-routes"].IsDefined())
                node.TailscaleAcceptRoutes = safe_as<bool>(singleproxy["accept-routes"]);
            singleproxy["exit-node"] >>= node.TailscaleExitNode;
            if(singleproxy["exit-node-allow-lan-access"].IsDefined())
                node.TailscaleExitNodeAllowLANAccess = safe_as<bool>(singleproxy["exit-node-allow-lan-access"]);
            if(singleproxy["mptcp"].IsDefined())
                node.MPTCP = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(!tfo.is_undef())
                node.TCPFastOpen = tfo;
            break;
        case "zerotier"_hash:
            group = ZEROTIER_DEFAULT_GROUP;
            node.Type = ProxyType::ZeroTier;
            node.Group = group;
            node.Remark = ps;
            node.Hostname = server;
            node.Port = to_int(port);
            node.UnderlyingProxy = underlying_proxy;
            singleproxy["hostname"] >>= node.Hostname;
            singleproxy["network"] >>= node.ZeroTierNetwork;
            singleproxy["state-dir"] >>= node.ZeroTierStateDir;
            singleproxy["identity-secret"] >>= node.ZeroTierIdentitySecret;
            singleproxy["planet"] >>= node.ZeroTierPlanet;
            if(singleproxy["ip-stack"].IsDefined() && singleproxy["ip-stack"].IsMap())
            {
                singleproxy["ip-stack"]["mode"] >>= node.IPStackMode;
                singleproxy["ip-stack"]["congestion-controller"] >>= node.IPStackCongestionController;
            }
            if(singleproxy["mtu"].IsDefined())
                node.Mtu = safe_as<int>(singleproxy["mtu"]);
            if(singleproxy["physical-mtu"].IsDefined())
                node.ZeroTierPhysicalMTU = safe_as<int>(singleproxy["physical-mtu"]);
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            node.UDP = udp;
            if(singleproxy["remote-dns-resolve"].IsDefined())
                node.RemoteDnsResolve = safe_as<bool>(singleproxy["remote-dns-resolve"]);
            if(singleproxy["dns"].IsDefined() && singleproxy["dns"].IsSequence())
            {
                for(const auto &v : singleproxy["dns"])
                    node.DnsServers.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["low-bandwidth"].IsDefined())
                node.ZeroTierLowBandwidth = safe_as<bool>(singleproxy["low-bandwidth"]);
            if(singleproxy["encrypted-hello"].IsDefined())
                node.ZeroTierEncryptedHello = safe_as<bool>(singleproxy["encrypted-hello"]);
            if(singleproxy["primary-port"].IsDefined())
                node.ZeroTierPrimaryPort = safe_as<int>(singleproxy["primary-port"]);
            if(singleproxy["secondary-port"].IsDefined())
                node.ZeroTierSecondaryPort = safe_as<int>(singleproxy["secondary-port"]);
            singleproxy["tcp-fallback-mode"] >>= node.ZeroTierTCPFallbackMode;
            singleproxy["tcp-fallback-relay"] >>= node.ZeroTierTCPFallbackRelay;
            if(singleproxy["orbit"].IsDefined() && singleproxy["orbit"].IsSequence())
            {
                for(const auto &orbit : singleproxy["orbit"])
                {
                    std::string world, seed;
                    if(orbit["world"].IsDefined())
                        orbit["world"] >>= world;
                    if(orbit["seed"].IsDefined())
                        orbit["seed"] >>= seed;
                    if(!world.empty())
                        node.ZeroTierOrbit.push_back(world + "|" + seed);
                }
            }
            singleproxy["remote-trace-target"] >>= node.ZeroTierRemoteTraceTarget;
            if(singleproxy["remote-trace-level"].IsDefined())
                node.ZeroTierRemoteTraceLevel = safe_as<uint64_t>(singleproxy["remote-trace-level"]);
            if(singleproxy["mptcp"].IsDefined())
                node.MPTCP = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(!tfo.is_undef())
                node.TCPFastOpen = tfo;
            break;
        case "easytier"_hash:
            group = EASYTIER_DEFAULT_GROUP;
            node.Type = ProxyType::EasyTier;
            node.Group = group;
            node.Remark = ps;
            node.Hostname = server;
            node.Port = to_int(port);
            node.UnderlyingProxy = underlying_proxy;
            singleproxy["network-name"] >>= node.EasyTierNetworkName;
            singleproxy["network-secret"] >>= node.EasyTierNetworkSecret;
            if(singleproxy["hostname"].IsDefined())
                singleproxy["hostname"] >>= node.EasyTierHostname;
            singleproxy["ipv4"] >>= node.EasyTierIPv4;
            if(singleproxy["dhcp"].IsDefined())
                node.EasyTierDHCP = safe_as<bool>(singleproxy["dhcp"]);
            if(singleproxy["peers"].IsDefined() && singleproxy["peers"].IsSequence())
            {
                for(const auto &v : singleproxy["peers"])
                    node.EasyTierPeers.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["listeners"].IsDefined() && singleproxy["listeners"].IsSequence())
            {
                for(const auto &v : singleproxy["listeners"])
                    node.EasyTierListeners.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["no-listener"].IsDefined())
                node.EasyTierNoListener = safe_as<bool>(singleproxy["no-listener"]);
            if(singleproxy["mapped-listeners"].IsDefined() && singleproxy["mapped-listeners"].IsSequence())
            {
                for(const auto &v : singleproxy["mapped-listeners"])
                    node.EasyTierMappedListeners.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["exit-nodes"].IsDefined() && singleproxy["exit-nodes"].IsSequence())
            {
                for(const auto &v : singleproxy["exit-nodes"])
                    node.EasyTierExitNodes.push_back(safe_as<std::string>(v));
            }
            if(singleproxy["proxy-networks"].IsDefined() && singleproxy["proxy-networks"].IsSequence())
            {
                for(const auto &v : singleproxy["proxy-networks"])
                    node.EasyTierProxyNetworks.push_back(safe_as<std::string>(v));
            }
            singleproxy["instance-name"] >>= node.EasyTierInstanceName;
            singleproxy["state-dir"] >>= node.EasyTierStateDir;
            if(singleproxy["udp"].IsDefined())
                udp = safe_as<bool>(singleproxy["udp"]);
            node.UDP = udp;
            if(singleproxy["accept-dns"].IsDefined())
                node.EasyTierAcceptDNS = safe_as<bool>(singleproxy["accept-dns"]);
            if(singleproxy["enable-exit-node"].IsDefined())
                node.EasyTierEnableExitNode = safe_as<bool>(singleproxy["enable-exit-node"]);
            if(singleproxy["enable-encryption"].IsDefined())
                node.EasyTierEnableEncryption = safe_as<bool>(singleproxy["enable-encryption"]);
            singleproxy["encryption-algorithm"] >>= node.EasyTierEncryptionAlgorithm;
            if(singleproxy["private-mode"].IsDefined())
                node.EasyTierPrivateMode = safe_as<bool>(singleproxy["private-mode"]);
            if(singleproxy["latency-first"].IsDefined())
                node.EasyTierLatencyFirst = safe_as<bool>(singleproxy["latency-first"]);
            if(singleproxy["disable-p2p"].IsDefined())
                node.EasyTierDisableP2P = safe_as<bool>(singleproxy["disable-p2p"]);
            if(singleproxy["enable-kcp-proxy"].IsDefined())
                node.EasyTierEnableKCPProxy = safe_as<bool>(singleproxy["enable-kcp-proxy"]);
            if(singleproxy["disable-kcp-input"].IsDefined())
                node.EasyTierDisableKCPInput = safe_as<bool>(singleproxy["disable-kcp-input"]);
            if(singleproxy["enable-quic-proxy"].IsDefined())
                node.EasyTierEnableQUICProxy = safe_as<bool>(singleproxy["enable-quic-proxy"]);
            if(singleproxy["disable-quic-input"].IsDefined())
                node.EasyTierDisableQUICInput = safe_as<bool>(singleproxy["disable-quic-input"]);
            if(singleproxy["mtu"].IsDefined())
                node.Mtu = safe_as<int>(singleproxy["mtu"]);
            singleproxy["tld-dns-zone"] >>= node.EasyTierTLDDNSZone;
            if(singleproxy["secure-mode"].IsDefined())
                node.EasyTierSecureMode = safe_as<bool>(singleproxy["secure-mode"]);
            singleproxy["local-private-key"] >>= node.EasyTierLocalPrivateKey;
            singleproxy["local-public-key"] >>= node.EasyTierLocalPublicKey;
            if(singleproxy["mptcp"].IsDefined())
                node.MPTCP = safe_as<bool>(singleproxy["mptcp"]);
            if(singleproxy["interface-name"].IsDefined())
                singleproxy["interface-name"] >>= node.InterfaceName;
            if(singleproxy["routing-mark"].IsDefined())
                node.RoutingMark = safe_as<int>(singleproxy["routing-mark"]);
            if(singleproxy["ip-version"].IsDefined())
                singleproxy["ip-version"] >>= node.IPVersion;
            if(!tfo.is_undef())
                node.TCPFastOpen = tfo;
            break;
        default:
            continue;
        }

        switch(hash_(proxytype))
        {
            case "vmess"_hash:
            case "trojan"_hash:
            case "vless"_hash:
                parseClashSmux(singleproxy["smux"], node);
                break;
            default:
                break;
        }

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
    #undef RESET_VARS
}

void explodeStdVMess(std::string vmess, Proxy &node)
{
    std::string add, port, type, id, aid, net, path, host, tls, remarks;
    std::string fingerprint, client_fingerprint, sni, alpn, skip_cert_verify, udp_str, tfo_str, ip_version;
    std::string addition;
    tribool v2ray_http_upgrade;
    vmess = vmess.substr(8);
    string_size pos;
    pos = vmess.rfind('#');
    if(pos != std::string::npos)
    {
        remarks = urlDecode(vmess.substr(pos + 1));
        vmess.erase(pos);
    }
    const std::string stdvmess_matcher = R"(^([a-z]+)(?:\+([a-z]+))?:([\da-f]{4}(?:[\da-f]{4}-){4}[\da-f]{12})-(\d+)@(.+):(\d+)(?:\/?\?(.*))?$)";
    if(regGetMatch(vmess, stdvmess_matcher, 8, 0, &net, &tls, &id, &aid, &add, &port, &addition))
        return;
    switch(hash_(net))
    {
    case "tcp"_hash:
    case "kcp"_hash:
        type = getUrlArg(addition, "type");
        break;
    case "http"_hash:
    case "ws"_hash:
    case "httpupgrade"_hash:
        host = getUrlArg(addition, "host");
        path = getUrlArg(addition, "path");
        if(net == "httpupgrade")
        {
            net = "ws";
            v2ray_http_upgrade = tribool(true);
        }
        break;
    case "quic"_hash:
        type = getUrlArg(addition, "security");
        host = getUrlArg(addition, "type");
        path = getUrlArg(addition, "key");
        break;
    default:
        return;
    }
    if(remarks.empty())
        remarks = add + ":" + port;
    alpn = urlDecode(getUrlArg(addition, "alpn"));
    std::vector<std::string> alpnList;
    if(!alpn.empty())
    {
        auto alpn_parts = split(alpn, ",");
        for(const auto &part : alpn_parts)
        {
            std::string value = trim(part);
            if(!value.empty())
                alpnList.push_back(value);
        }
    }
    // Extended parameters
    sni = getUrlArg(addition, "sni");
    if(sni.empty())
        sni = getUrlArg(addition, "servername");
    fingerprint = getUrlArg(addition, "fp");
    if(fingerprint.empty())
        fingerprint = getUrlArg(addition, "fingerprint");
    client_fingerprint = getUrlArg(addition, "client-fingerprint");
    if(client_fingerprint.empty())
        client_fingerprint = getUrlArg(addition, "clientFingerprint");
    skip_cert_verify = getUrlArg(addition, "skip-cert-verify");
    if(skip_cert_verify.empty())
        skip_cert_verify = getUrlArg(addition, "allowInsecure");
    udp_str = getUrlArg(addition, "udp");
    tfo_str = getUrlArg(addition, "tfo");
    ip_version = getUrlArg(addition, "ip-version");
    if(ip_version.empty())
        ip_version = getUrlArg(addition, "ipVersion");
    // Convert boolean strings
    tribool udp = udp_str == "true" || udp_str == "1" ? tribool(true) : (udp_str == "false" || udp_str == "0" ? tribool(false) : tribool());
    tribool tfo = tfo_str == "true" || tfo_str == "1" ? tribool(true) : (tfo_str == "false" || tfo_str == "0" ? tribool(false) : tribool());
    tribool scv = skip_cert_verify == "true" || skip_cert_verify == "1" ? tribool(true) : (skip_cert_verify == "false" || skip_cert_verify == "0" ? tribool(false) : tribool());
    if(!ip_version.empty())
        node.IPVersion = ip_version;

    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, "auto", path, host, "", tls, sni, alpnList, udp, tfo, scv, tribool(), "", fingerprint, client_fingerprint, v2ray_http_upgrade);
}

void explodeShadowrocket(std::string rocket, Proxy &node)
{
    std::string add, port, type, id, aid, net = "tcp", path, host, tls, cipher, remarks;
    std::string obfs; //for other style of link
    std::string fingerprint, client_fingerprint, sni, alpn, skip_cert_verify, udp_str, tfo_str, ip_version;
    std::string addition;
    rocket = rocket.substr(8);

    string_size pos = rocket.find('?');
    addition = rocket.substr(pos + 1);
    rocket.erase(pos);

    if(regGetMatch(urlSafeBase64Decode(rocket), "(.*?):(.*)@(.*):(.*)", 5, 0, &cipher, &id, &add, &port))
        return;
    if(port == "0")
        return;
    remarks = urlDecode(getUrlArg(addition, "remarks"));
    obfs = getUrlArg(addition, "obfs");
    if(!obfs.empty())
    {
        if(obfs == "websocket")
        {
            net = "ws";
            host = getUrlArg(addition, "obfsParam");
            path = getUrlArg(addition, "path");
        }
    }
    else
    {
        net = getUrlArg(addition, "network");
        host = getUrlArg(addition, "wsHost");
        path = getUrlArg(addition, "wspath");
    }
    tls = getUrlArg(addition, "tls") == "1" ? "tls" : "";
    aid = getUrlArg(addition, "aid");

    if(aid.empty())
        aid = "0";

    if(remarks.empty())
        remarks = add + ":" + port;
    alpn = getUrlArg(addition, "alpn");
    std::vector<std::string> alpnList;
    if(!alpn.empty())
        alpnList.push_back(alpn);
    // Extended parameters
    sni = getUrlArg(addition, "sni");
    if(sni.empty())
        sni = getUrlArg(addition, "servername");
    fingerprint = getUrlArg(addition, "fp");
    if(fingerprint.empty())
        fingerprint = getUrlArg(addition, "fingerprint");
    client_fingerprint = getUrlArg(addition, "client-fingerprint");
    if(client_fingerprint.empty())
        client_fingerprint = getUrlArg(addition, "clientFingerprint");
    skip_cert_verify = getUrlArg(addition, "skip-cert-verify");
    if(skip_cert_verify.empty())
        skip_cert_verify = getUrlArg(addition, "allowInsecure");
    udp_str = getUrlArg(addition, "udp");
    tfo_str = getUrlArg(addition, "tfo");
    ip_version = getUrlArg(addition, "ip-version");
    if(ip_version.empty())
        ip_version = getUrlArg(addition, "ipVersion");
    // Convert boolean strings
    tribool udp = udp_str == "true" || udp_str == "1" ? tribool(true) : (udp_str == "false" || udp_str == "0" ? tribool(false) : tribool());
    tribool tfo = tfo_str == "true" || tfo_str == "1" ? tribool(true) : (tfo_str == "false" || tfo_str == "0" ? tribool(false) : tribool());
    tribool scv = skip_cert_verify == "true" || skip_cert_verify == "1" ? tribool(true) : (skip_cert_verify == "false" || skip_cert_verify == "0" ? tribool(false) : tribool());
    if(!ip_version.empty())
        node.IPVersion = ip_version;

    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, cipher, path, host, "", tls, sni, alpnList, udp, tfo, scv, tribool(), "", fingerprint, client_fingerprint);
}

void explodeKitsunebi(std::string kit, Proxy &node)
{
    std::string add, port, type, id, aid = "0", net = "tcp", path, host, tls, cipher = "auto", remarks;
    std::string fingerprint, client_fingerprint, sni, alpn, skip_cert_verify, udp_str, tfo_str, ip_version;
    std::string addition;
    string_size pos;
    kit = kit.substr(9);

    pos = kit.find('#');
    if(pos != std::string::npos)
    {
        remarks = kit.substr(pos + 1);
        kit = kit.substr(0, pos);
    }

    pos = kit.find('?');
    addition = kit.substr(pos + 1);
    kit = kit.substr(0, pos);

    if(regGetMatch(kit, "(.*?)@(.*):(.*)", 4, 0, &id, &add, &port))
        return;
    pos = port.find('/');
    if(pos != std::string::npos)
    {
        path = port.substr(pos);
        port.erase(pos);
    }
    if(port == "0")
        return;
    net = getUrlArg(addition, "network");
    tls = getUrlArg(addition, "tls") == "true" ? "tls" : "";
    host = getUrlArg(addition, "ws.host");

    if(remarks.empty())
        remarks = add + ":" + port;
    alpn = getUrlArg(addition, "alpn");
    std::vector<std::string> alpnList;
    if(!alpn.empty())
        alpnList.push_back(alpn);
    // Extended parameters
    sni = getUrlArg(addition, "sni");
    if(sni.empty())
        sni = getUrlArg(addition, "servername");
    fingerprint = getUrlArg(addition, "fp");
    if(fingerprint.empty())
        fingerprint = getUrlArg(addition, "fingerprint");
    client_fingerprint = getUrlArg(addition, "client-fingerprint");
    if(client_fingerprint.empty())
        client_fingerprint = getUrlArg(addition, "clientFingerprint");
    skip_cert_verify = getUrlArg(addition, "skip-cert-verify");
    if(skip_cert_verify.empty())
        skip_cert_verify = getUrlArg(addition, "allowInsecure");
    udp_str = getUrlArg(addition, "udp");
    tfo_str = getUrlArg(addition, "tfo");
    ip_version = getUrlArg(addition, "ip-version");
    if(ip_version.empty())
        ip_version = getUrlArg(addition, "ipVersion");
    // Convert boolean strings
    tribool udp = udp_str == "true" || udp_str == "1" ? tribool(true) : (udp_str == "false" || udp_str == "0" ? tribool(false) : tribool());
    tribool tfo = tfo_str == "true" || tfo_str == "1" ? tribool(true) : (tfo_str == "false" || tfo_str == "0" ? tribool(false) : tribool());
    tribool scv = skip_cert_verify == "true" || skip_cert_verify == "1" ? tribool(true) : (skip_cert_verify == "false" || skip_cert_verify == "0" ? tribool(false) : tribool());
    if(!ip_version.empty())
        node.IPVersion = ip_version;

    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, cipher, path, host, "", tls, sni, alpnList, udp, tfo, scv, tribool(), "", fingerprint, client_fingerprint);
}

void explodeStdWireguard(std::string wg, Proxy &node)
{
    // support both wireguard:// and wg://
    wg = regReplace(wg, "wg://", "wireguard://");
    wg = regReplace(wg, "wireguard://", "");
    std::string pubkey, host, port, addition, remarks;
    tribool udp;
    std::string privkey, selfip, selfipv6, psk, dns, mtu, keepalive, allowed_ips, client_id, dialer_proxy;
    size_t pos = wg.rfind("#");
    if(pos != std::string::npos)
    {
        remarks = urlDecode(wg.substr(pos + 1));
        wg.erase(pos);
    }
    pos = wg.find("/?");
    if(pos != std::string::npos)
    {
        addition = wg.substr(pos + 2);
        wg.erase(pos);
    }
    if(regGetMatch(wg, R"(^([^@]+)@([^:]+):(\d+)$)", 4, 0, &pubkey, &host, &port) != 0)
        return;
    // parse optional query parameters (values are percent-encoded per RFC 3986)
    privkey = urlDecode(getUrlArg(addition, "private-key"));
    selfip = urlDecode(getUrlArg(addition, "self-ip"));
    selfipv6 = urlDecode(getUrlArg(addition, "self-ip-v6"));
    psk = urlDecode(getUrlArg(addition, "preshared-key"));
    dns = urlDecode(getUrlArg(addition, "dns"));
    mtu = getUrlArg(addition, "mtu");
    keepalive = getUrlArg(addition, "keepalive");
    allowed_ips = urlDecode(getUrlArg(addition, "allowed-ips"));
    client_id = urlDecode(getUrlArg(addition, "client-id"));
    dialer_proxy = urlDecode(getUrlArg(addition, "dialer-proxy"));
    std::string udp_str = getUrlArg(addition, "udp");
    if(!udp_str.empty())
        udp = tribool(udp_str == "true" || udp_str == "1");
    string_array dns_arr = split(dns, ",");
    string_array reserved_arr = split(urlDecode(getUrlArg(addition, "reserved")), ",");
    string_array peers_arr = split(urlDecode(getUrlArg(addition, "peers")), ",");
    if(!allowed_ips.empty())
        node.AllowedIPs = allowed_ips;

    wireguardConstruct(node, WG_DEFAULT_GROUP, remarks, host, port, selfip, selfipv6, privkey, pubkey, psk, dns_arr, mtu, keepalive, "", client_id, udp, "", reserved_arr, peers_arr, dialer_proxy, tribool());
}

void explodeStdOpenVPN(std::string openvpn, Proxy &node)
{
    openvpn = regReplace(openvpn, "openvpn://", "");
    std::string username, password, hostname, port, proto, dev, cipher, auth, ca, cert, key, tls_crypt, comp_lzo, ping_str, ping_restart_str, mtu, dns, remarks, addition;
    tribool remote_dns_resolve_flag;
    StringMap peer_info_map;
    size_t pos = openvpn.rfind("#");
    if(pos != std::string::npos)
    {
        remarks = urlDecode(openvpn.substr(pos + 1));
        openvpn.erase(pos);
    }
    pos = openvpn.find("?");
    if(pos != std::string::npos)
    {
        addition = openvpn.substr(pos + 1);
        openvpn.erase(pos);
    }
    // Parse username:password@host:port
    if(strFind(openvpn, "@"))
    {
        if(regGetMatch(openvpn, R"(^([^:]+):([^@]+)@([^:]+):(\d+)$)", 5, 0, &username, &password, &hostname, &port) != 0)
            return;
    }
    else
    {
        if(regGetMatch(openvpn, R"(^([^:]+):(\d+)$)", 3, 0, &hostname, &port) != 0)
            return;
    }
    proto = getUrlArg(addition, "proto");
    if(proto.empty()) proto = "udp";
    dev = getUrlArg(addition, "dev");
    cipher = getUrlArg(addition, "cipher");
    auth = getUrlArg(addition, "auth");
    ca = urlSafeBase64Decode(getUrlArg(addition, "ca"));
    cert = urlSafeBase64Decode(getUrlArg(addition, "cert"));
    key = urlSafeBase64Decode(getUrlArg(addition, "key"));
    tls_crypt = urlSafeBase64Decode(getUrlArg(addition, "tls-crypt"));
    std::string tls_auth = urlSafeBase64Decode(getUrlArg(addition, "tls-auth"));
    std::string key_direction = getUrlArg(addition, "key-direction");
    if(key_direction.empty())
        key_direction = getUrlArg(addition, "key_direction");
    std::string handshake_timeout_str = getUrlArg(addition, "handshake-timeout");
    if(handshake_timeout_str.empty())
        handshake_timeout_str = getUrlArg(addition, "handshake_timeout");
    std::string tran_window_str = getUrlArg(addition, "tran-window");
    if(tran_window_str.empty())
        tran_window_str = getUrlArg(addition, "tran_window");
    comp_lzo = getUrlArg(addition, "comp-lzo");
    tribool udp_flag;
    std::string udp_str = getUrlArg(addition, "udp");
    if(!udp_str.empty())
        udp_flag = tribool(udp_str == "true" || udp_str == "1");
    ping_str = getUrlArg(addition, "ping");
    ping_restart_str = getUrlArg(addition, "ping-restart");
    mtu = getUrlArg(addition, "mtu");
    dns = getUrlArg(addition, "dns");
    std::string rdns_str = getUrlArg(addition, "remote-dns-resolve");
    if(!rdns_str.empty())
        remote_dns_resolve_flag = tribool(rdns_str == "true" || rdns_str == "1");
    string_array dns_arr = split(dns, ",");
    std::string peer_info_str = getUrlArg(addition, "peer-info");
    if(!peer_info_str.empty())
    {
        string_array peer_pairs = split(peer_info_str, ";");
        for(const auto &pair : peer_pairs)
        {
            size_t eq_pos = pair.find('=');
            if(eq_pos != std::string::npos)
                peer_info_map[urlDecode(pair.substr(0, eq_pos))] = urlDecode(pair.substr(eq_pos + 1));
        }
    }
    if(!tran_window_str.empty())
        node.OpenVPNTranWindow = to_int(tran_window_str);

    openvpnConstruct(node, OPENVPN_DEFAULT_GROUP, remarks, hostname, port, proto, dev, cipher, auth, ca, cert, key, tls_crypt, mtu, udp_flag, "", remote_dns_resolve_flag, dns_arr, peer_info_map, username, password, comp_lzo, to_int(ping_str), to_int(ping_restart_str), tls_auth, key_direction, to_int(handshake_timeout_str));
}

void explodeStdHysteria2(std::string hysteria2, Proxy &node)
{
    std::string add, port, ports, password, host, insecure, up, down, alpn, obfs, obfs_password, remarks, sni, fingerprint;
    std::string ca, ca_str, cwnd, hop_interval;
    std::string ech_enable, ech_config, initial_stream_receive_window, max_stream_receive_window;
    std::string initial_connection_receive_window, max_connection_receive_window;
    std::string addition;
    tribool scv, udp;
    hysteria2 = hysteria2.substr(12);
    string_size pos;
    pos = hysteria2.rfind("#");
    if (pos != hysteria2.npos) {
        remarks = urlDecode(hysteria2.substr(pos + 1));
        hysteria2.erase(pos);
    }
    pos = hysteria2.rfind("?");
    if (pos != hysteria2.npos) {
        addition = hysteria2.substr(pos + 1);
        hysteria2.erase(pos);
    }
    if(!hysteria2.empty() && hysteria2.back() == '/')
        hysteria2.pop_back();
    auto parse_port_spec = [](const std::string &port_spec, std::string &primary_port) {
        if(port_spec.empty())
        {
            primary_port = "443";
            return true;
        }
        const auto port_entries = split(port_spec, ",");
        for(const auto &raw_entry : port_entries)
        {
            const auto entry = trim(raw_entry);
            if(entry.empty())
                continue;

            if(regMatch(entry, R"(^\d+$)"))
            {
                primary_port = entry;
                return true;
            }
            std::string range_begin, range_end;
            if(!regGetMatch(entry, R"(^(\d+)-(\d+)$)", 3, 0, &range_begin, &range_end))
            {
                primary_port = range_begin;
                return true;
            }
        }
        return false;
    };
    auto parse_authority = [&](const std::string &authority, std::string &server, std::string &primary_port, std::string &port_spec) {
        std::string hostport = authority;
        if(strFind(hostport, "@"))
        {
            const auto at_pos = hostport.find('@');
            password = urlDecode(hostport.substr(0, at_pos));
            hostport = hostport.substr(at_pos + 1);
        }
        if(hostport.empty())
            return false;
        if(hostport.front() == '[')
        {
            const auto bracket_pos = hostport.find(']');
            if(bracket_pos == std::string::npos)
                return false;
            server = hostport.substr(1, bracket_pos - 1);
            if(bracket_pos + 1 < hostport.size())
            {
                if(hostport[bracket_pos + 1] != ':')
                    return false;
                port_spec = hostport.substr(bracket_pos + 2);
            }
        }
        else
        {
            const auto colon_pos = hostport.rfind(':');
            if(colon_pos != std::string::npos)
            {
                const std::string candidate_port = hostport.substr(colon_pos + 1);
                if(candidate_port.find(',') != std::string::npos || candidate_port.find('-') != std::string::npos || regMatch(candidate_port, R"(^\d+$)"))
                {
                    server = hostport.substr(0, colon_pos);
                    port_spec = candidate_port;
                }
                else
                {
                    server = hostport;
                }
            }
            else
            {
                server = hostport;
            }
        }
        if(server.empty())
            return false;
        if(!parse_port_spec(port_spec, primary_port))
            return false;
        // a plain single port in the authority is just the main port, not a hopping spec
        if(regMatch(port_spec, R"(^\d+$)"))
            port_spec.clear();
        return true;
    };
    if(!parse_authority(hysteria2, add, port, ports))
        return;
    if(password.empty())
        password = urlDecode(getUrlArg(addition, "password"));
    if(password.empty())
    {
        password = urlDecode(getUrlArg(addition, "auth"));
        if (password.empty())
            return;
    }
    scv = getUrlArg(addition, "insecure");
    up = getUrlArg(addition, "up");
    down = getUrlArg(addition, "down");
    alpn = urlDecode(getUrlArg(addition, "alpn"));
    std::vector<std::string> alpnList;
    if(!alpn.empty())
        alpnList.push_back(alpn);
    obfs = urlDecode(getUrlArg(addition, "obfs"));
    obfs_password = urlDecode(getUrlArg(addition, "obfs-password"));
    std::string obfs_min_packet_size_str = getUrlArg(addition, "obfs-min-packet-size");
    std::string obfs_max_packet_size_str = getUrlArg(addition, "obfs-max-packet-size");
    sni = urlDecode(getUrlArg(addition, "sni"));
    if(sni.empty())
        sni = urlDecode(getUrlArg(addition, "peer"));
    fingerprint = urlDecode(getUrlArg(addition, "pinSHA256"));
    if(fingerprint.empty())
        fingerprint = urlDecode(getUrlArg(addition, "fingerprint"));
    const std::string query_ports = urlDecode(getUrlArg(addition, "ports"));
    if(!query_ports.empty())
        ports = query_ports;
    if(ports.empty())
        ports = urlDecode(getUrlArg(addition, "mport"));
    ca = urlDecode(getUrlArg(addition, "ca"));
    ca_str = urlDecode(getUrlArg(addition, "ca-str"));
    cwnd = urlDecode(getUrlArg(addition, "cwnd"));
    hop_interval = urlDecode(getUrlArg(addition, "hop-interval"));
    ech_enable = urlDecode(getUrlArg(addition, "ech-enable"));
    if(ech_enable.empty())
        ech_enable = urlDecode(getUrlArg(addition, "ech"));
    ech_config = urlDecode(getUrlArg(addition, "ech-config"));
    initial_stream_receive_window = urlDecode(getUrlArg(addition, "initial-stream-receive-window"));
    max_stream_receive_window = urlDecode(getUrlArg(addition, "max-stream-receive-window"));
    initial_connection_receive_window = urlDecode(getUrlArg(addition, "initial-connection-receive-window"));
    max_connection_receive_window = urlDecode(getUrlArg(addition, "max-connection-receive-window"));
    udp = getUrlArg(addition, "udp");
    if (remarks.empty())
        remarks = add + ":" + port;

    hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, remarks, add, port, ports, up, down, password, "", obfs, obfs_password, sni, fingerprint, ca, ca_str, cwnd, hop_interval, ech_enable, ech_config, initial_stream_receive_window, max_stream_receive_window, initial_connection_receive_window, max_connection_receive_window, udp, tribool(), scv, "", alpnList, to_int(obfs_min_packet_size_str), to_int(obfs_max_packet_size_str));
    return;
}

void explodeHysteria2(std::string hysteria2, Proxy &node)
{
    hysteria2 = regReplace(hysteria2, "(hysteria2|hy2)://", "hysteria2://");
    // replace /? with ?
    hysteria2 = regReplace(hysteria2, "/\\?", "?", true, false);
    if(startsWith(hysteria2, "hysteria2://"))
        explodeStdHysteria2(hysteria2, node);
}

void explodeStdHysteria(std::string hysteria, Proxy &node)
{
    std::string add, port, remarks;
    std::string ports, protocol, obfs_protocol, up, up_speed, down, down_speed, auth, auth_str, obfs, sni, fingerprint, ca, ca_str, recv_window_conn, recv_window, disable_mtu_discovery, hop_interval, alpn;
    std::vector<std::string> alpnList;
    std::string addition;
    hysteria = hysteria.substr(11);
    string_size pos;
    pos = hysteria.rfind("#");
    if(pos != hysteria.npos)
    {
        remarks = urlDecode(hysteria.substr(pos + 1));
        hysteria.erase(pos);
    }
    const std::string stdhysteria_matcher = R"(^(.*)[:](\d+)[?](.*)$)";
    if(regGetMatch(hysteria, stdhysteria_matcher, 4, 0, &add, &port, &addition))
        return;
    protocol = getUrlArg(addition, "protocol");
    obfs_protocol = getUrlArg(addition, "obfs-protocol");
    up = getUrlArg(addition, "upmbps");
    up_speed = getUrlArg(addition, "up-speed");
    down = getUrlArg(addition, "downmbps");
    down_speed = getUrlArg(addition, "down-speed");
    auth = getUrlArg(addition, "auth");
    auth_str = getUrlArg(addition, "auth_str");
    obfs = getUrlArg(addition, "obfs");
    sni = getUrlArg(addition, "peer");
    fingerprint = getUrlArg(addition, "fingerprint");
    alpn = getUrlArg(addition, "alpn");
    ca = getUrlArg(addition, "ca");
    ca_str = getUrlArg(addition, "ca-str");
    recv_window_conn = getUrlArg(addition, "recv-window-conn");
    recv_window = getUrlArg(addition, "recv-window");
    disable_mtu_discovery = getUrlArg(addition, "disable-mtu-discovery");
    hop_interval = getUrlArg(addition, "hop-interval");
    tribool scv = getUrlArg(addition, "insecure");
    if(remarks.empty())
        remarks = add + ":" + port;

    hysteriaConstruct(node, HYSTERIA_DEFAULT_GROUP, remarks, add, port, ports, protocol, obfs_protocol, up, up_speed, down, down_speed, auth, auth_str, obfs, sni, fingerprint, ca, ca_str, recv_window_conn, recv_window, disable_mtu_discovery, hop_interval, alpnList, alpn, tribool(), scv, "");
    return;
}

void explodeStdMasque(std::string masque, Proxy &node)
{
    std::string add, port, remarks, addition;
    std::string private_key, public_key, ip, ipv6, mtu, network, congestion_controller;
    tribool udp, remote_dns_resolve;
    StringArray dnsservers;
    masque = masque.substr(8);
    string_size pos;
    pos = masque.rfind("#");
    if(pos != masque.npos)
    {
        remarks = urlDecode(masque.substr(pos + 1));
        masque.erase(pos);
    }
    pos = masque.rfind("?");
    if(pos != masque.npos)
    {
        addition = masque.substr(pos + 1);
        masque.erase(pos);
    }
    if(regGetMatch(masque, R"(^(.*?):(\d+)$)", 3, 0, &add, &port) != 0)
        return;
    private_key = getUrlArg(addition, "private_key");
    if(private_key.empty())
        private_key = getUrlArg(addition, "private-key");
    public_key = getUrlArg(addition, "public_key");
    if(public_key.empty())
        public_key = getUrlArg(addition, "public-key");
    ip = getUrlArg(addition, "ip");
    ipv6 = getUrlArg(addition, "ipv6");
    mtu = getUrlArg(addition, "mtu");
    network = getUrlArg(addition, "network");
    std::string udpstr = getUrlArg(addition, "udp");
    if(!udpstr.empty())
    {
        if(udpstr == "1" || udpstr == "true")
            udp = tribool(true);
        else
            udp = tribool(false);
    }
    std::string dproxy = getUrlArg(addition, "dialer_proxy");
    if(dproxy.empty())
        dproxy = getUrlArg(addition, "dialer-proxy");
    std::string rds = getUrlArg(addition, "remote_dns_resolve");
    if(rds.empty())
        rds = getUrlArg(addition, "remote-dns-resolve");
    if(!rds.empty())
    {
        if(rds == "1" || rds == "true")
            remote_dns_resolve = tribool(true);
        else
            remote_dns_resolve = tribool(false);
    }
    std::string dns = getUrlArg(addition, "dns");
    if(!dns.empty())
        dnsservers = split(dns, ",");
    congestion_controller = getUrlArg(addition, "congestion_controller");
    if(congestion_controller.empty())
        congestion_controller = getUrlArg(addition, "congestion-controller");
    std::string sni_val = getUrlArg(addition, "sni");
    std::string cwnd_str = getUrlArg(addition, "cwnd");
    std::string bbr_profile = getUrlArg(addition, "bbr-profile");
    std::string handshake_timeout_str = getUrlArg(addition, "handshake-timeout");
    std::string insecure_str = getUrlArg(addition, "insecure");
    if(insecure_str.empty())
        insecure_str = getUrlArg(addition, "allowInsecure");
    tribool scv_val;
    if(!insecure_str.empty())
        scv_val = tribool(insecure_str == "1" || insecure_str == "true");
    std::string uri_val = getUrlArg(addition, "uri");
    if(remarks.empty())
        remarks = add + ":" + port;
    if(!bbr_profile.empty())
        node.BBRProfile = bbr_profile;
    if(!handshake_timeout_str.empty())
        node.HandshakeTimeout = to_int(handshake_timeout_str);
    if(!scv_val.is_undef())
        node.AllowInsecure = scv_val;
    if(!uri_val.empty())
        node.MasqueURI = uri_val;

    masqueConstruct(node, MASQUE_DEFAULT_GROUP, remarks, add, port, private_key, public_key, ip, ipv6, mtu, network, udp, dproxy, remote_dns_resolve, dnsservers, congestion_controller, sni_val, cwnd_str);
}

void explodeStdTUIC(std::string TUIC, Proxy &node)
{
    std::string add, port,uuid, ip, password, token, heartbeat_interval, disable_sni, reduce_rtt, request_timeout;
    std::string udp_relay_mode, congestion_controller, max_udp_relay_packet_size, max_open_streams;
    std::string alpn, sni, fast_open, remarks, addition;
    tribool tfo, scv;
    TUIC = regReplace(TUIC, "^tuic://", "");
    string_size pos;
    pos = TUIC.rfind("#");
    if(pos != TUIC.npos)
    {
        remarks = urlDecode(TUIC.substr(pos + 1));
        TUIC.erase(pos);
    }
    pos = TUIC.rfind("?");
    if(pos != TUIC.npos)
    {
        addition = TUIC.substr(pos + 1);
        TUIC.erase(pos);
    }
    if(strFind(TUIC, "@"))
    {
        if(regGetMatch(TUIC, R"(^(.*?):(.*?)@(.*?):(\d+)$)", 5, 0, &uuid, &password, &add, &port) == 0)
        {
            token = "";
        }
        else if(regGetMatch(TUIC, R"(^(.*?)@(.*?):(\d+)$)", 4, 0, &token, &add, &port) == 0)
        {
            uuid = "";
            password = "";
        }
        else
        {
            return;
        }
    }
    else
    {
        token = getUrlArg(addition, "token");
        uuid = getUrlArg(addition, "uuid");
        password = getUrlArg(addition, "password");
        if(!strFind(TUIC, ":"))
            return;
        if(regGetMatch(TUIC, R"(^(.*?):(\d+)$)", 3, 0, &add, &port))
            return;
    }
    token = getUrlArg(addition, "token");
    heartbeat_interval = getUrlArg(addition, "heartbeat_interval");
    if(heartbeat_interval.empty())
        heartbeat_interval = getUrlArg(addition, "heartbeat-interval");
    disable_sni = getUrlArg(addition, "disable_sni");
    if(disable_sni.empty())
        disable_sni = getUrlArg(addition, "disable-sni");
    reduce_rtt = getUrlArg(addition, "reduce_rtt");
    if(reduce_rtt.empty())
        reduce_rtt = getUrlArg(addition, "reduce-rtt");
    request_timeout = getUrlArg(addition, "request_timeout");
    if(request_timeout.empty())
        request_timeout = getUrlArg(addition, "request-timeout");
    udp_relay_mode = getUrlArg(addition, "udp_relay_mode");
    if(udp_relay_mode.empty())
        udp_relay_mode = getUrlArg(addition, "udp-relay-mode");
    congestion_controller = getUrlArg(addition, "congestion_control");
    if(congestion_controller.empty())
        congestion_controller = getUrlArg(addition, "congestion-controller");
    max_udp_relay_packet_size = getUrlArg(addition, "max_udp_relay_packet_size");
    if(max_udp_relay_packet_size.empty())
        max_udp_relay_packet_size = getUrlArg(addition, "max-udp-relay-packet-size");
    max_open_streams = getUrlArg(addition, "max_open_streams");
    if(max_open_streams.empty())
        max_open_streams = getUrlArg(addition, "max-open-streams");
    alpn = getUrlArg(addition, "alpn");
    sni = getUrlArg(addition, "sni");
    fast_open = getUrlArg(addition, "fast_open");
    if(fast_open.empty())
        fast_open = getUrlArg(addition, "fast-open");
    scv = getUrlArg(addition, "insecure");
    if(scv.is_undef())
        scv = tribool(getUrlArg(addition, "allowInsecure"));
    if(scv.is_undef())
        scv = tribool(getUrlArg(addition, "skip-cert-verify"));
    ip = getUrlArg(addition, "ip");
    std::string tuic_version = getUrlArg(addition, "version");
    std::string cwnd_str = getUrlArg(addition, "cwnd");
    std::string recv_window_conn_str = getUrlArg(addition, "recv_window_conn");
    if(recv_window_conn_str.empty())
        recv_window_conn_str = getUrlArg(addition, "recv-window-conn");
    std::string recv_window_str = getUrlArg(addition, "recv_window");
    if(recv_window_str.empty())
        recv_window_str = getUrlArg(addition, "recv-window");
    std::string disable_mtu_discovery_str = getUrlArg(addition, "disable_mtu_discovery");
    if(disable_mtu_discovery_str.empty())
        disable_mtu_discovery_str = getUrlArg(addition, "disable-mtu-discovery");
    std::string max_datagram_frame_size_str = getUrlArg(addition, "max_datagram_frame_size");
    if(max_datagram_frame_size_str.empty())
        max_datagram_frame_size_str = getUrlArg(addition, "max-datagram-frame-size");
    tribool udp_over_stream_val;
    std::string udp_over_stream_str = getUrlArg(addition, "udp_over_stream");
    if(udp_over_stream_str.empty())
        udp_over_stream_str = getUrlArg(addition, "udp-over-stream");
    if(!udp_over_stream_str.empty())
        udp_over_stream_val = tribool(udp_over_stream_str);
    int udp_over_stream_version_val = 0;
    std::string udp_over_stream_version_str = getUrlArg(addition, "udp_over_stream_version");
    if(udp_over_stream_version_str.empty())
        udp_over_stream_version_str = getUrlArg(addition, "udp-over-stream-version");
    if(!udp_over_stream_version_str.empty())
        udp_over_stream_version_val = to_int(udp_over_stream_version_str);
    if (remarks.empty())
        remarks = add + ":" + port;

    TUICConstruct(node, TUIC_DEFAULT_GROUP, remarks, add, port, uuid, password, ip, heartbeat_interval, alpn, disable_sni, reduce_rtt, request_timeout, udp_relay_mode, congestion_controller, max_udp_relay_packet_size, max_open_streams, sni, fast_open, token, tuic_version, tfo, scv, std::string(), udp_over_stream_val, udp_over_stream_version_val, cwnd_str, recv_window_conn_str, recv_window_str, tribool(disable_mtu_discovery_str), max_datagram_frame_size_str);
}


void explodeStdMieru(std::string mieru, Proxy &node)
{
    std::string username, password, host, port, ports, profile, protocol, multiplexing, mtu, remarks;
    std::string addition, port_range, handshake_mode;
    tribool udp, tfo, scv, tls13;
    mieru = regReplace(mieru, "^mierus?://", "");
    string_size pos;
    pos = mieru.rfind("#");
    if(pos != mieru.npos)
    {
        remarks = urlDecode(mieru.substr(pos + 1));
        mieru.erase(pos);
    }
    pos = mieru.rfind("?");
    if(pos != mieru.npos)
    {
        addition = mieru.substr(pos + 1);
        mieru.erase(pos);
    }
    if(regGetMatch(mieru, R"(^(.*?):(.*?)@(.*)$)", 4, 0, &username, &password, &host) != 0)
        return;
    username = urlDecode(username);
    password = urlDecode(password);
    // mierus simple links may contain repeated port/protocol pairs.
    // strategy: keep the first pair only, which matches current single-endpoint Proxy model.
    std::vector<std::string> port_items, protocol_items;
    for(const auto &item : split(addition, "&"))
    {
        auto eq = item.find('=');
        if(eq == std::string::npos)
            continue;
        const std::string key = urlDecode(item.substr(0, eq));
        const std::string value = urlDecode(item.substr(eq + 1));
        if(key == "port")
            port_items.emplace_back(value);
        else if(key == "protocol")
            protocol_items.emplace_back(value);
    }
    port = getUrlArg(addition, "port");
    if(!port_items.empty())
        port = port_items[0];
    if(port.find('-') != std::string::npos)
    {
        port_range = port;
        port.clear();
    }
    port_range = getUrlArg(addition, "port-range");
    if(port_range.empty())
        port_range = getUrlArg(addition, "port_range");
    if(port_range.empty() && port.find('-') != std::string::npos)
    {
        port_range = port;
        port.clear();
    }
    protocol = getUrlArg(addition, "protocol");
    if(!protocol_items.empty())
        protocol = protocol_items[0];
    if(protocol.empty())
        protocol = getUrlArg(addition, "transport");
    if(protocol.empty())
        protocol = "TCP";
    multiplexing = getUrlArg(addition, "multiplexing");
    if(multiplexing.empty())
        multiplexing = "MULTIPLEXING_LOW";
    handshake_mode = getUrlArg(addition, "handshake-mode");
    if(handshake_mode.empty())
        handshake_mode = getUrlArg(addition, "handshake_mode");
    mtu = getUrlArg(addition, "mtu");
    std::string udp_str = getUrlArg(addition, "udp");
    if(!udp_str.empty())
        udp = tribool(udp_str == "true" || udp_str == "1");
    std::string traffic_pattern = getUrlArg(addition, "traffic-pattern");
    if(traffic_pattern.empty())
        traffic_pattern = getUrlArg(addition, "traffic_pattern");
    if(remarks.empty())
        remarks = host;

    mieruConstruct(node, "MieruGroup", remarks, port, password, host, ports, username, multiplexing, protocol, udp, tfo, scv, tls13, "", port_range, handshake_mode, traffic_pattern);
}

void explodeStdNaive(std::string naive, Proxy &node)
{
    // format: naive+(https|http|quic)://[username:password@]host[:port][?insecure-concurrency=<num>&sni=<sni>][#remarks]
    std::string username, password, host, port, remarks, addition, sni;
    std::string protocol = "https";
    if(startsWith(naive, "naive+quic://"))
        protocol = "quic";
    else if(startsWith(naive, "naive+http://"))
        protocol = "http";
    naive = naive.substr(naive.find("://") + 3);
    string_size pos;
    pos = naive.rfind("#");
    if(pos != naive.npos)
    {
        remarks = urlDecode(naive.substr(pos + 1));
        naive.erase(pos);
    }
    pos = naive.rfind("?");
    if(pos != naive.npos)
    {
        addition = naive.substr(pos + 1);
        naive.erase(pos);
    }
    if(!naive.empty() && naive.back() == '/')
        naive.pop_back();
    pos = naive.rfind("@");
    if(pos != naive.npos)
    {
        std::string userinfo = naive.substr(0, pos);
        naive.erase(0, pos + 1);
        // split before decoding: a ':' inside the credentials is percent-encoded in the link
        string_size sep = userinfo.find(':');
        if(sep == userinfo.npos)
            password = urlDecode(userinfo);
        else
        {
            username = urlDecode(userinfo.substr(0, sep));
            password = urlDecode(userinfo.substr(sep + 1));
        }
    }
    if(!naive.empty() && naive.front() == '[')
    {
        pos = naive.find(']');
        if(pos == naive.npos)
            return;
        host = naive.substr(1, pos - 1);
        if(naive.compare(pos + 1, 1, ":") == 0)
            port = naive.substr(pos + 2);
    }
    else
    {
        pos = naive.rfind(':');
        if(pos != naive.npos)
        {
            // an unbracketed IPv6 authority cannot be told apart from host:port
            if(naive.find(':') != pos)
                return;
            host = naive.substr(0, pos);
            port = naive.substr(pos + 1);
        }
        else
            host = naive;
    }
    if(host.empty() || (host.find(':') != host.npos && !isIPv6(host)))
        return;
    if(port.empty())
        port = "443";
    if(port.find_first_not_of("0123456789") != port.npos)
        return;
    int port_num = to_int(port);
    if(port_num < 1 || port_num > 65535)
        return;
    sni = urlDecode(getUrlArg(addition, "sni"));
    int insecure_concurrency = to_int(getUrlArg(addition, "insecure-concurrency"));
    if(remarks.empty())
        remarks = host;

    naiveConstruct(node, NAIVE_DEFAULT_GROUP, remarks, host, port, username, password, sni, protocol, insecure_concurrency, "", 0, 0, tribool(), tribool(), tribool());
}

static bool tsubasaValidAlsoEntry(const std::string &entry)
{
    // mirrors mihomo's netip.ParseAddr / ParseAddrPort validation:
    // a bare IP, or host:port where an IPv6 host must be bracketed and the port non-zero
    if(entry.empty())
        return false;
    if(isIPv4(entry) || isIPv6(entry))
        return true;
    string_size pos = entry.rfind(':');
    if(pos == entry.npos || pos == 0 || pos + 1 >= entry.size())
        return false;
    std::string host = entry.substr(0, pos), portStr = entry.substr(pos + 1);
    if(host.size() > 2 && host.front() == '[' && host.back() == ']')
        host = host.substr(1, host.size() - 2);
    else if(host.find(':') != host.npos)
        return false;
    if(!isIPv4(host) && !isIPv6(host))
        return false;
    if(portStr.find_first_not_of("0123456789") != portStr.npos)
        return false;
    int port_num = to_int(portStr);
    return port_num >= 1 && port_num <= 65535;
}

void explodeStdTsubasa(std::string tsubasa, Proxy &node)
{
    // format: tsubasa://<password>@<host>:<port>[?transport=&obfs=&look=&sni=&hello=&also=&via=#name]
    // follows mihomo common/convert/converter.go; invalid links leave the node empty
    if(!startsWith(tsubasa, "tsubasa://"))
        return;
    tsubasa = tsubasa.substr(10);
    std::string password, host, port, remarks, addition;
    string_size pos;
    pos = tsubasa.rfind("#");
    if(pos != tsubasa.npos)
    {
        remarks = urlDecode(tsubasa.substr(pos + 1));
        tsubasa.erase(pos);
    }
    pos = tsubasa.rfind("?");
    if(pos != tsubasa.npos)
    {
        addition = tsubasa.substr(pos + 1);
        tsubasa.erase(pos);
    }
    if(!tsubasa.empty() && tsubasa.back() == '/')
        tsubasa.pop_back();
    pos = tsubasa.rfind("@");
    if(pos == tsubasa.npos)
        return; // password required
    password = urlDecode(tsubasa.substr(0, pos));
    tsubasa.erase(0, pos + 1);
    if(password.empty())
        return;
    if(!tsubasa.empty() && tsubasa.front() == '[')
    {
        pos = tsubasa.find(']');
        if(pos == tsubasa.npos)
            return;
        host = tsubasa.substr(1, pos - 1);
        if(tsubasa.compare(pos + 1, 1, ":") != 0)
            return;
        port = tsubasa.substr(pos + 2);
    }
    else
    {
        pos = tsubasa.rfind(':');
        if(pos == tsubasa.npos)
            return; // port required
        if(tsubasa.find(':') != pos)
            return; // unbracketed IPv6 authority
        host = tsubasa.substr(0, pos);
        port = tsubasa.substr(pos + 1);
    }
    if(host.empty() || (host.find(':') != host.npos && !isIPv6(host)))
        return;
    int port_num = 0;
    if(!tsubasaParseLinkPort(port, port_num))
        return; // range-checked: std::atoi could wrap huge values into 1..65535
    if(!getUrlArg(addition, "via").empty())
        return; // relay chains are not supported
    std::string look = toLower(urlDecode(getUrlArg(addition, "look")));
    std::string transport = toLower(urlDecode(getUrlArg(addition, "transport")));
    if(transport != "" && transport != "udp" && transport != "faketcp-auto")
    {
        if(transport != "tcp")
            return;
        // legacy links used tcp/tls for what is now QUIC over UDP
        if(look == "tls")
            look = "quic";
    }
    // kept for share-link round trips only: mihomo's outbound has no
    // transport key, so this never reaches clash YAML
    std::string stored_transport = (transport.empty() || transport == "udp")
                                   ? "" : transport;
    std::string obfs = toLower(urlDecode(getUrlArg(addition, "obfs")));
    bool obfs_on = false;
    if(obfs == "tls")
    {
        if(!look.empty())
            return; // obfs and look are mutually exclusive
        obfs_on = true;
    }
    else if(obfs != "" && obfs != "none")
        return;
    std::string look_name, hello;
    if(!look.empty())
    {
        if(look != "quic")
            return;
        look_name = urlDecode(getUrlArg(addition, "sni"));
        if(toLower(urlDecode(getUrlArg(addition, "hello"))) == "browser")
            hello = "browser";
    }
    std::vector<std::string> also;
    std::string also_raw = urlDecode(getUrlArg(addition, "also"));
    if(!also_raw.empty())
    {
        for(const auto &entry : split(also_raw, ","))
        {
            std::string item = trim(entry);
            if(item.empty() || !tsubasaValidAlsoEntry(item))
                return;
            also.push_back(item);
        }
    }
    // mirrors mihomo converter.go (cbfc624): plain numbers only, <=8 items,
    // non-zero and unique — ranges like 443-445 are rejected in links.
    // subconverter's split() drops trailing empty segments (unlike Go's
    // strings.Split), so leading/trailing/consecutive commas are rejected
    // explicitly before splitting.
    std::string ports_raw = urlDecode(getUrlArg(addition, "ports"));
    if(!ports_raw.empty())
    {
        if(ports_raw.front() == ',' || ports_raw.back() == ',' ||
           ports_raw.find(",,") != std::string::npos)
            return;
        std::vector<std::string> items = split(ports_raw, ",");
        if(items.size() > 8)
            return;
        std::vector<int> seen;
        for(const auto &raw : items)
        {
            std::string item = trim(raw);
            int value = 0;
            if(!tsubasaParseLinkPort(item, value))
                return;
            bool duplicate = false;
            for(int prior : seen)
            {
                if(prior == value)
                {
                    duplicate = true;
                    break;
                }
            }
            if(duplicate)
                return;
            seen.push_back(value);
        }
    }
    if(remarks.empty())
    {
        remarks = isIPv6(host) ? "[" + host + "]:" + port : host + ":" + port;
    }

    tsubasaConstruct(node, TSUBASA_DEFAULT_GROUP, remarks, host, port, password, true, tribool(), tribool());
    if(obfs_on)
        node.TsubasaObfs = true;
    node.TsubasaTransport = stored_transport;
    node.TsubasaPorts = ports_raw;
    node.TsubasaLook = look;
    node.TsubasaLookName = look_name;
    node.TsubasaHello = hello;
    node.TsubasaAlso = also;
}

void explodeStdAnyTLS(std::string anytls, Proxy &node)
{
    std::string add, port, password, sni, alpn, fingerprint, remarks, addition,idle_session_check_interval,idle_session_timeout,min_idle_session;
    std::string client_fingerprint;
    std::vector<std::string> alpnList;
    tribool tfo, scv, reuse;
    anytls = anytls.substr(9);
    string_size pos;
    pos = anytls.rfind("#");
    if(pos != anytls.npos)
    {
        remarks = urlDecode(anytls.substr(pos + 1));
        anytls.erase(pos);
    }
    pos = anytls.rfind("?");
    if(pos != anytls.npos)
    {
        addition = anytls.substr(pos + 1);
        anytls.erase(pos);
    }
    if(!anytls.empty() && anytls.back() == '/')
        anytls.pop_back();
    if(strFind(anytls, "@"))
    {
        if(regGetMatch(anytls, R"(^(.*?)@(.*?):(\d+)$)", 4, 0, &password, &add, &port) == 0)
        {
            password = urlDecode(password);
        }
        else if(regGetMatch(anytls, R"(^(.*?)@(.*)$)", 3, 0, &password, &add) == 0)
        {
            password = urlDecode(password);
            port = "443";
        }
        else
        {
            return;
        }
    }
    else
    {
        password = getUrlArg(addition, "password");
        if(password.empty()) return;
        if(regGetMatch(anytls, R"(^(.*?):(\d+)$)", 3, 0, &add, &port) != 0)
        {
            add = anytls;
            port = "443";
        }
    }
    if(port.empty())
        port = "443";
    sni = getUrlArg(addition, "sni");
    if(sni.empty())
        sni = getUrlArg(addition, "peer");
    alpn = getUrlArg(addition, "alpn");
    if (!alpn.empty()) alpnList.push_back(alpn);
    fingerprint = urlDecode(getUrlArg(addition, "hpkp"));
    client_fingerprint = getUrlArg(addition, "fp");
    if(client_fingerprint.empty())
        client_fingerprint = getUrlArg(addition, "client-fingerprint");
    tfo = tribool(getUrlArg(addition, "tfo"));
    scv = tribool(getUrlArg(addition, "insecure"));
    reuse = tribool(getUrlArg(addition, "reuse"));
    if(remarks.empty())
        remarks = add + ":" + port;
    if(!client_fingerprint.empty())
        node.ClientFingerprint = client_fingerprint;

    anyTLSConstruct(node, "AnyTLS", remarks, add, port, password, sni, alpnList, fingerprint, idle_session_check_interval, idle_session_timeout, min_idle_session,tfo, scv, tribool(), "", "", "", reuse);
}

void explodeStdSudoku(std::string sudoku, Proxy &node)
{
    std::string add, port, key, aead, padding_min, padding_max, ascii, remarks, addition, http_mask;
    std::string http_mask_mode, http_mask_tls, http_mask_host, http_mask_multiplex, enable_pure_downlink, custom_table;
    std::string disable_http_mask, path_root, handshake_timeout;
    std::vector<std::string> custom_tables;
    std::string server_key, udp_mode, conns;
    double padding_rate = -1;
    string_size pos;
    // strip schema (allow sudoku:// and sudoku1://)
    pos = sudoku.find("://");
    if(pos != sudoku.npos)
        sudoku = sudoku.substr(pos + 3);
    pos = sudoku.rfind("#");
    if(pos != sudoku.npos)
    {
        remarks = urlDecode(sudoku.substr(pos + 1));
        sudoku.erase(pos);
    }
    pos = sudoku.rfind("?");
    if(pos != sudoku.npos)
    {
        addition = sudoku.substr(pos + 1);
        sudoku.erase(pos);
    }
    if(strFind(sudoku, "@"))
    {
        if(regGetMatch(sudoku, R"(^(.*)@(.*?):(\d+)$)", 4, 0, &key, &add, &port))
            return;
        key = urlDecode(key);
    }
    else
    {
        // try host:port
        if(regGetMatch(sudoku, R"(^(.*?):(\d+)$)", 3, 0, &add, &port))
        {
            // nothing
        }
        else
            return;
    }
    if(!addition.empty())
    {
        std::string key_from_query = getUrlArg(addition, "key");
        if(!key_from_query.empty())
            key = key_from_query;
        aead = getUrlArg(addition, "aead-method");
        if(aead.empty())
            aead = getUrlArg(addition, "aead_method");
        padding_min = getUrlArg(addition, "padding-min");
        if(padding_min.empty())
            padding_min = getUrlArg(addition, "padding_min");
        padding_max = getUrlArg(addition, "padding-max");
        if(padding_max.empty())
            padding_max = getUrlArg(addition, "padding_max");
        std::string padding_rate_str = getUrlArg(addition, "padding-rate");
        if(padding_rate_str.empty())
            padding_rate_str = getUrlArg(addition, "padding_rate");
        if(!padding_rate_str.empty())
            padding_rate = to_number<double>(padding_rate_str, -1);
        server_key = getUrlArg(addition, "server-key");
        if(server_key.empty())
            server_key = getUrlArg(addition, "server_key");
        udp_mode = getUrlArg(addition, "udp-mode");
        if(udp_mode.empty())
            udp_mode = getUrlArg(addition, "udp_mode");
        conns = getUrlArg(addition, "conns");
        ascii = getUrlArg(addition, "table-type");
        if(ascii.empty())
            ascii = getUrlArg(addition, "table_type");
        http_mask = getUrlArg(addition, "http-mask");
        if(http_mask.empty())
            http_mask = getUrlArg(addition, "http_mask");
        http_mask_mode = getUrlArg(addition, "http-mask-mode");
        if(http_mask_mode.empty())
            http_mask_mode = getUrlArg(addition, "http_mask_mode");
        http_mask_tls = getUrlArg(addition, "http-mask-tls");
        if(http_mask_tls.empty())
            http_mask_tls = getUrlArg(addition, "http_mask_tls");
        http_mask_host = getUrlArg(addition, "http-mask-host");
        if(http_mask_host.empty())
            http_mask_host = getUrlArg(addition, "http_mask_host");
        http_mask_multiplex = getUrlArg(addition, "http-mask-multiplex");
        if(http_mask_multiplex.empty())
            http_mask_multiplex = getUrlArg(addition, "http_mask_multiplex");
        enable_pure_downlink = getUrlArg(addition, "enable-pure-downlink");
        if(enable_pure_downlink.empty())
            enable_pure_downlink = getUrlArg(addition, "enable_pure_downlink");
        disable_http_mask = getUrlArg(addition, "disable-http-mask");
        if(disable_http_mask.empty())
            disable_http_mask = getUrlArg(addition, "disable_http_mask");
        path_root = getUrlArg(addition, "path-root");
        if(path_root.empty())
            path_root = getUrlArg(addition, "path_root");
        handshake_timeout = getUrlArg(addition, "handshake-timeout");
        if(handshake_timeout.empty())
            handshake_timeout = getUrlArg(addition, "handshake_timeout");
        custom_table = getUrlArg(addition, "custom-table");
        if(custom_table.empty())
            custom_table = getUrlArg(addition, "custom_table");
        std::string custom_tables_str = getUrlArg(addition, "custom-tables");
        if(custom_tables_str.empty())
            custom_tables_str = getUrlArg(addition, "custom_tables");
        if(!custom_tables_str.empty())
            custom_tables = split(custom_tables_str, ",");
    }
    if(remarks.empty())
        remarks = add + ":" + port;

    sudokuConstruct(node, "SudokuGroup", remarks, add, port, key, aead, padding_min, padding_max, padding_rate, ascii, http_mask, http_mask_mode, http_mask_tls, http_mask_host, http_mask_multiplex, enable_pure_downlink, disable_http_mask, path_root, handshake_timeout, custom_table, custom_tables, server_key, udp_mode, to_int(conns), "");
}

void explodeAnyTLS(std::string anytls, Proxy &node)
{
    anytls = regReplace(anytls, "(anytls)://", "anytls://");
    anytls = regReplace(anytls, "/\\?", "?", true, false);
    if(regMatch(anytls, "anytls://(.*?)[:](.*)"))
    {
        explodeStdAnyTLS(anytls, node);
        return;
    }
}

void explodeStdVLESS(std::string vless, Proxy &node)
{
    std::string add, port, type, uuid, aid, net, flow, public_key, short_id, fingerprint, mode, path, host, tls, remarks, sni, addition, alpn, encryption, security;
    std::string decoded, userinfo, hostinfo;
    string_array user_parts;
    std::vector<std::string> alpnList;
    tribool tfo, scv, vless_udp, v2ray_http_upgrade, v2ray_http_upgrade_fast_open;
    std::string packet_encoding, spider_x;
    vless = vless.substr(8);
    string_size pos;
    pos = vless.rfind("#");
    if(pos != vless.npos)
    {
        remarks = urlDecode(vless.substr(pos + 1));
        vless.erase(pos);
    }
    pos = vless.rfind("?");
    if(pos != vless.npos)
    {
        addition = vless.substr(pos + 1);
        vless.erase(pos);
    }
    if(strFind(vless, "@"))
    {
        if(regGetMatch(vless, R"(^(.*?)@(.*?):(\d+)$)", 4, 0, &uuid, &add, &port))
            return;
    }
    else
    {
        decoded = urlSafeBase64Decode(vless);
        uuid = getUrlArg(addition, "uuid");
        if(uuid.empty() && strFind(decoded, "@") && strFind(decoded, ":"))
        {
            userinfo = decoded.substr(0, decoded.find('@'));
            hostinfo = decoded.substr(decoded.find('@') + 1);
            if(strFind(userinfo, ":"))
            {
                user_parts = split(userinfo, ":");
                if(user_parts.size() >= 2)
                    uuid = user_parts[1];
            }
            else
            {
                uuid = userinfo;
            }
            if(regGetMatch(hostinfo, R"(^(.*?):(\d+)$)", 3, 0, &add, &port) != 0)
                return;
        }
        else if(regGetMatch(vless, R"(^(.*?):(\d+)$)", 3, 0, &add, &port) != 0)
            return;
    }
    if(uuid.empty())
        return;
    if (!addition.empty())
    {
        sni = urlDecode(getUrlArg(addition, "sni"));
        if(sni.empty())
            sni = urlDecode(getUrlArg(addition, "peer"));
        net = getUrlArg(addition, "type");
        if(net.empty())
        {
            // Shadowrocket-style links carry the transport in obfs=
            std::string obfs_val = getUrlArg(addition, "obfs");
            if(obfs_val == "websocket")
                net = "ws";
            else if(obfs_val == "grpc")
                net = "grpc";
            else
                net = "tcp";
        }
        if(net == "raw")
            net = "tcp";
        alpn = urlDecode(getUrlArg(addition, "alpn"));
        if(!alpn.empty())
        {
            auto alpn_parts = split(alpn, ",");
            for(const auto &part : alpn_parts)
            {
                std::string value = trim(part);
                if(!value.empty())
                    alpnList.push_back(value);
            }
        }
        // pcs/hpkp pin the server certificate; fp is the uTLS client fingerprint
        fingerprint = getUrlArg(addition, "pcs");
        if(fingerprint.empty())
            fingerprint = getUrlArg(addition, "hpkp");
        flow = getUrlArg(addition, "flow");
        if(flow.empty() && getUrlArg(addition, "xtls") == "2")
            flow = "xtls-rprx-vision"; // Shadowrocket-style Vision flow
        encryption = getUrlArg(addition, "encryption");
        public_key = getUrlArg(addition, "pbk");
        security = getUrlArg(addition, "security");
        if(security.empty())
        {
            // Shadowrocket-style links enable TLS with tls=1 (REALITY when pbk is present)
            const std::string tls_flag = getUrlArg(addition, "tls");
            if(tls_flag == "1" || toLower(tls_flag) == "true")
                security = public_key.empty() ? "tls" : "reality";
        }
        short_id = getUrlArg(addition, "sid");
        if(short_id.empty())
            short_id = getUrlArg(addition, "short_id");
        spider_x = getUrlArg(addition, "spx");
        tfo = tribool(getUrlArg(addition, "tfo"));
        std::string insecure_val = getUrlArg(addition, "insecure");
        if (insecure_val.empty())
            insecure_val = getUrlArg(addition, "allowInsecure");
        scv = tribool(insecure_val);
        tls = security;  // Set tls to security value (tls/reality)
        std::string temp_val;
        if(!(temp_val = getUrlArg(addition, "udp")).empty())
            vless_udp = tribool(temp_val);
        if(!(temp_val = getUrlArg(addition, "xudp")).empty())
            node.XUDP = tribool(temp_val);
        if(!(temp_val = getUrlArg(addition, "fp")).empty() || !(temp_val = getUrlArg(addition, "client-fingerprint")).empty())
            node.ClientFingerprint = temp_val;
        if(!(temp_val = getUrlArg(addition, "vcn")).empty())
            node.NameCertVerify = temp_val;
        if(!(temp_val = getUrlArg(addition, "packetEncoding")).empty() || !(temp_val = getUrlArg(addition, "packet-encoding")).empty())
        {
            packet_encoding = temp_val;
            node.PacketEncoding = temp_val;
        }
        if(!(temp_val = getUrlArg(addition, "ech")).empty() || !(temp_val = getUrlArg(addition, "ech-config")).empty())
            node.EchConfig = temp_val;
        if(!(temp_val = getUrlArg(addition, "max-early-data")).empty())
            node.WsMaxEarlyData = to_int(temp_val);
        else if(!(temp_val = getUrlArg(addition, "ed")).empty())
            node.WsMaxEarlyData = to_int(temp_val);
        if(!(temp_val = getUrlArg(addition, "early-data-header-name")).empty())
            node.WsEarlyDataHeaderName = temp_val;
        else if(!(temp_val = getUrlArg(addition, "eh")).empty())
            node.WsEarlyDataHeaderName = temp_val;
        if(!(temp_val = getUrlArg(addition, "support-x25519mlkem768")).empty())
            node.SupportX25519Mlkem768 = tribool(temp_val);
        if(remarks.empty())
        {
            remarks = urlDecode(getUrlArg(addition, "remark"));
            if(remarks.empty())
                remarks = urlDecode(getUrlArg(addition, "remarks"));
        }
        switch(hash_(net))
        {
            case "tcp"_hash:
            case "ws"_hash:
            case "httpupgrade"_hash:
                type = getUrlArg(addition, "headerType");
                path = urlDecode(getUrlArg(addition, "path"));
                host = urlDecode(getUrlArg(addition, "host"));
                if(host.empty())
                    host = urlDecode(getUrlArg(addition, "obfsParam")); // Shadowrocket: Host header
                if(!(temp_val = getUrlArg(addition, "v2ray-http-upgrade")).empty())
                {
                    node.V2rayHttpUpgrade = tribool(temp_val);
                    v2ray_http_upgrade = node.V2rayHttpUpgrade;
                }
                if(!(temp_val = getUrlArg(addition, "v2ray-http-upgrade-fast-open")).empty())
                {
                    node.V2rayHttpUpgradeFastOpen = tribool(temp_val);
                    v2ray_http_upgrade_fast_open = node.V2rayHttpUpgradeFastOpen;
                }
                if(net == "httpupgrade") // v2rayN/sing-box share links: type=httpupgrade
                {
                    net = "ws";
                    node.V2rayHttpUpgrade = tribool(true);
                    v2ray_http_upgrade = node.V2rayHttpUpgrade;
                }
                break;
            case "h2"_hash:
                type = getUrlArg(addition, "headerType");
                host = urlDecode(getUrlArg(addition, "host"));
                path = urlDecode(getUrlArg(addition, "path"));
                break;
            case "xhttp"_hash:
                type = getUrlArg(addition, "headerType");
                host = urlDecode(getUrlArg(addition, "host"));
                path = urlDecode(getUrlArg(addition, "path"));
                mode = getUrlArg(addition, "mode");
                break;
            case "grpc"_hash:
                host = urlDecode(getUrlArg(addition, "authority"));
                if(host.empty())
                    host = urlDecode(getUrlArg(addition, "sni"));
                path = urlDecode(getUrlArg(addition, "serviceName"));
                if(path.empty())
                    path = urlDecode(getUrlArg(addition, "grpc-service-name"));
                if(path.empty())
                    path = urlDecode(getUrlArg(addition, "path")); // Shadowrocket: service name in path
                mode = getUrlArg(addition, "mode");
                break;
            case "quic"_hash:
                type = getUrlArg(addition, "headerType");
                host = getUrlArg(addition, "quicSecurity");
                path = getUrlArg(addition, "key");
                break;
            default:
                return;
        }
        if(net == "xhttp")
        {
            // XHTTP extra from share links (URL-encoded JSON, Xray field names);server-only settings and downloadSettings are not supported
            const std::string extra = urlDecode(getUrlArg(addition, "extra"));
            if(!extra.empty())
            {
                Document extra_doc;
                extra_doc.Parse(extra.c_str());
                if(extra_doc.IsObject())
                {
                    std::string str_val;
                    if(host.empty())
                        GetMember(extra_doc, "host", host);
                    if(path.empty())
                        GetMember(extra_doc, "path", path);
                    if(mode.empty())
                        GetMember(extra_doc, "mode", mode);
                    if(extra_doc.HasMember("headers") && extra_doc["headers"].IsObject())
                    {
                        std::string encoded;
                        for(auto it = extra_doc["headers"].MemberBegin(); it != extra_doc["headers"].MemberEnd(); ++it)
                        {
                            const std::string key = it->name.GetString();
                            if(key.empty())
                                continue;
                            if(toLower(key) == "host")
                            {
                                if(host.empty() && it->value.IsString())
                                    host = it->value.GetString();
                                continue;
                            }
                            auto append_entry = [&encoded, &key](const std::string &value)
                            {
                                if(!encoded.empty())
                                    encoded += ";";
                                encoded += urlEncode(key) + "=" + urlEncode(value);
                            };
                            if(it->value.IsArray())
                            {
                                for(const auto &item : it->value.GetArray())
                                {
                                    std::string value;
                                    item >> value;
                                    append_entry(value);
                                }
                            }
                            else
                            {
                                std::string value;
                                it->value >> value;
                                append_entry(value);
                            }
                        }
                        if(!encoded.empty())
                            node.XHTTPHeaders = encoded;
                    }
                    GetMember(extra_doc, "xPaddingBytes", node.XHTTPXPaddingBytes);
                    GetMember(extra_doc, "xPaddingKey", node.XHTTPXPaddingKey);
                    GetMember(extra_doc, "xPaddingHeader", node.XHTTPXPaddingHeader);
                    GetMember(extra_doc, "xPaddingPlacement", node.XHTTPXPaddingPlacement);
                    GetMember(extra_doc, "xPaddingMethod", node.XHTTPXPaddingMethod);
                    GetMember(extra_doc, "uplinkHTTPMethod", node.XHTTPUplinkHTTPMethod);
                    GetMember(extra_doc, "sessionIDPlacement", node.XHTTPSessionPlacement);
                    GetMember(extra_doc, "sessionIDKey", node.XHTTPSessionKey);
                    GetMember(extra_doc, "sessionIDTable", node.XHTTPSessionTable);
                    GetMember(extra_doc, "sessionIDLength", node.XHTTPSessionLength);
                    GetMember(extra_doc, "seqPlacement", node.XHTTPSeqPlacement);
                    GetMember(extra_doc, "seqKey", node.XHTTPSeqKey);
                    GetMember(extra_doc, "uplinkDataPlacement", node.XHTTPUplinkDataPlacement);
                    GetMember(extra_doc, "uplinkDataKey", node.XHTTPUplinkDataKey);
                    GetMember(extra_doc, "uplinkChunkSize", node.XHTTPUplinkChunkSize);
                    GetMember(extra_doc, "scMaxEachPostBytes", node.XHTTPScMaxEachPostBytes);
                    GetMember(extra_doc, "scMinPostsIntervalMs", node.XHTTPScMinPostsIntervalMs);
                    GetMember(extra_doc, "xPaddingObfsMode", str_val);
                    if(!str_val.empty())
                        node.XHTTPXPaddingObfsMode = tribool(str_val);
                    GetMember(extra_doc, "noGRPCHeader", str_val);
                    if(!str_val.empty())
                        node.XHTTPNoGRPCHeader = tribool(str_val);
                    if(extra_doc.HasMember("xmux") && extra_doc["xmux"].IsObject())
                    {
                        const auto &xmux = extra_doc["xmux"];
                        GetMember(xmux, "maxConcurrency", node.XHTTPReuseMaxConcurrency);
                        GetMember(xmux, "maxConnections", node.XHTTPReuseMaxConnections);
                        GetMember(xmux, "cMaxReuseTimes", node.XHTTPReuseCMaxReuseTimes);
                        GetMember(xmux, "hMaxRequestTimes", node.XHTTPReuseHMaxRequestTimes);
                        GetMember(xmux, "hMaxReusableSecs", node.XHTTPReuseHMaxReusableSecs);
                        GetMember(xmux, "hKeepAlivePeriod", str_val);
                        if(!str_val.empty())
                            node.XHTTPReuseHKeepAlivePeriod = to_int(str_val);
                    }
                }
            }
        }
        if(remarks.empty())
        {
            remarks = urlDecode(getUrlArg(addition, "remark"));
            if(remarks.empty())
                remarks = urlDecode(getUrlArg(addition, "remarks"));
        }
    }
    if(remarks.empty())
        remarks = add + ":" + port;
    node.TLSSecure = security == "tls" || security == "reality";

    // keep the uTLS client fingerprint as parsed; vlessConstruct would otherwise fall back to the certificate pin (pcs/hpkp)
    const std::string client_fingerprint_val = node.ClientFingerprint;
    vlessConstruct(node, VLESS_DEFAULT_GROUP, remarks, add, port, type, uuid, net, "", flow, mode, path, host, "", tls, public_key, short_id, fingerprint, sni, alpnList, packet_encoding, encryption, vless_udp, tfo, scv, tribool(), "", v2ray_http_upgrade, v2ray_http_upgrade_fast_open, tribool(), tribool(), "", "", spider_x);
    node.ClientFingerprint = client_fingerprint_val;
    return;
}

void explodeVLESS(std::string vless, Proxy &node)
{
    vless = regReplace(vless, "(vless)://", "vless://");
    vless = regReplace(vless, "/\\?", "?", true, false);
    explodeStdVLESS(vless, node);
}

void explodeSudoku(std::string sudoku, Proxy &node)
{
    sudoku = regReplace(sudoku, "(sudoku)://", "sudoku://");
    sudoku = regReplace(sudoku, "/\\?", "?", true, false);
    explodeStdSudoku(sudoku, node);
}

void explodeStdTrustTunnel(std::string trusttunnel, Proxy &node)
{
    std::string auth, endpoint, add, port, remarks, addition;
    std::string user, password, sni, alpn, client_fingerprint, congestion_controller;
    std::vector<std::string> alpnList;
    tribool health_check, udp, scv, quic;
    string_size pos;
    trusttunnel = regReplace(trusttunnel, "^trusttunnel://", "");
    pos = trusttunnel.rfind("#");
    if(pos != trusttunnel.npos)
    {
        remarks = urlDecode(trusttunnel.substr(pos + 1));
        trusttunnel.erase(pos);
    }
    pos = trusttunnel.rfind("?");
    if(pos != trusttunnel.npos)
    {
        addition = trusttunnel.substr(pos + 1);
        trusttunnel.erase(pos);
    }
    if(regGetMatch(trusttunnel, R"(^(.*?)@(.*)$)", 3, 0, &auth, &endpoint) != 0)
        return;
    std::string decoded_auth = urlSafeBase64Decode(auth);
    if(!strFind(decoded_auth, ":"))
        decoded_auth = base64Decode(auth);
    if(!strFind(decoded_auth, ":"))
        decoded_auth = urlDecode(auth);
    if(!strFind(decoded_auth, ":"))
        return;
    pos = decoded_auth.find(':');
    user = decoded_auth.substr(0, pos);
    password = decoded_auth.substr(pos + 1);
    if(!endpoint.empty() && endpoint.front() == '[')
    {
        const auto close = endpoint.find(']');
        if(close == std::string::npos || close + 1 >= endpoint.size() || endpoint[close + 1] != ':')
            return;
        add = endpoint.substr(0, close + 1);
        port = endpoint.substr(close + 2);
    }
    else
    {
        if(regGetMatch(endpoint, R"(^(.*?):(\d+)$)", 3, 0, &add, &port) != 0)
            return;
    }
    auto parse_bool = [](const std::string &v) -> tribool {
        if(v.empty())
            return tribool();
        const std::string lv = toLower(v);
        if(lv == "1" || lv == "true")
            return tribool(true);
        if(lv == "0" || lv == "false")
            return tribool(false);
        return tribool();
    };
    sni = getUrlArg(addition, "sni");
    if(sni.empty())
        sni = getUrlArg(addition, "peer");
    alpn = getUrlArg(addition, "alpn");
    if(!alpn.empty())
    {
        auto parts = split(alpn, ",");
        for(const auto &p : parts)
            alpnList.emplace_back(trim(p));
    }
    client_fingerprint = getUrlArg(addition, "client-fingerprint");
    if(client_fingerprint.empty())
        client_fingerprint = getUrlArg(addition, "client_fingerprint");
    health_check = parse_bool(getUrlArg(addition, "health-check"));
    if(health_check.is_undef())
        health_check = parse_bool(getUrlArg(addition, "health_check"));
    udp = parse_bool(getUrlArg(addition, "udp"));
    scv = parse_bool(getUrlArg(addition, "skip-cert-verify"));
    if(scv.is_undef())
        scv = parse_bool(getUrlArg(addition, "skip_cert_verify"));
    if(scv.is_undef())
        scv = parse_bool(getUrlArg(addition, "insecure"));
    quic = parse_bool(getUrlArg(addition, "quic"));
    tribool h3_val = parse_bool(getUrlArg(addition, "h3"));
    std::string headers_val = urlDecode(getUrlArg(addition, "headers"));
    congestion_controller = getUrlArg(addition, "congestion-controller");
    if(congestion_controller.empty())
        congestion_controller = getUrlArg(addition, "congestion_controller");
    std::string cwnd_str = getUrlArg(addition, "cwnd");
    std::string bbr_profile = getUrlArg(addition, "bbr-profile");
    if(bbr_profile.empty())
        bbr_profile = getUrlArg(addition, "bbr_profile");
    std::string fingerprint_val = getUrlArg(addition, "fingerprint");
    std::string certificate_val = getUrlArg(addition, "certificate");
    std::string private_key_val = getUrlArg(addition, "private-key");
    if(private_key_val.empty())
        private_key_val = getUrlArg(addition, "private_key");
    std::string name_cert_verify_val = getUrlArg(addition, "name-cert-verify");
    if(name_cert_verify_val.empty())
        name_cert_verify_val = getUrlArg(addition, "name_cert_verify");
    std::string max_connections_str = getUrlArg(addition, "max-connections");
    if(max_connections_str.empty())
        max_connections_str = getUrlArg(addition, "max_connections");
    std::string min_streams_str = getUrlArg(addition, "min-streams");
    if(min_streams_str.empty())
        min_streams_str = getUrlArg(addition, "min_streams");
    std::string max_streams_str = getUrlArg(addition, "max-streams");
    if(max_streams_str.empty())
        max_streams_str = getUrlArg(addition, "max_streams");
    if(remarks.empty())
        remarks = add + ":" + port;
    if(!cwnd_str.empty())
        node.CWND = to_int(cwnd_str);
    if(!bbr_profile.empty())
        node.BBRProfile = bbr_profile;
    if(!fingerprint_val.empty())
        node.Fingerprint = fingerprint_val;
    if(!certificate_val.empty())
        node.Certificate = certificate_val;
    if(!private_key_val.empty())
        node.CertificateKey = private_key_val;
    if(!name_cert_verify_val.empty())
        node.NameCertVerify = name_cert_verify_val;
    if(!max_connections_str.empty())
        node.GrpcMaxConnections = to_int(max_connections_str);
    if(!min_streams_str.empty())
        node.GrpcMinStreams = to_int(min_streams_str);
    if(!max_streams_str.empty())
        node.GrpcMaxStreams = to_int(max_streams_str);
    if(!h3_val.is_undef())
        node.H3 = h3_val;
    if(!headers_val.empty())
        node.CustomHeaders = headers_val;

    trusttunnelConstruct(node, TRUSTTUNNEL_DEFAULT_GROUP, remarks, add, port, user, password, sni, alpnList, client_fingerprint, health_check, udp, scv, quic, congestion_controller, "");
}

void explodeTTDeepLink(std::string tt, Proxy &node)
{
    std::string remarks;
    std::string payload;
    string_size pos = tt.rfind("#");
    if(pos != tt.npos)
    {
        remarks = urlDecode(tt.substr(pos + 1));
        tt.erase(pos);
    }
    if(!startsWith(tt, "tt://?"))
        return;
    payload = tt.substr(6);
    if(payload.empty())
        return;
    std::string raw = urlSafeBase64Decode(payload);
    if(raw.empty())
        return;
    auto read_varint = [&raw](string_size &offset, uint64_t &value) -> bool {
        if(offset >= raw.size())
            return false;
        const auto first = static_cast<unsigned char>(raw[offset]);
        const auto prefix = (first >> 6) & 0x03;
        const string_size len = static_cast<string_size>(1u << prefix);
        if(offset + len > raw.size())
            return false;
        value = first & 0x3Fu;
        for(string_size i = 1; i < len; i++)
            value = (value << 8) | static_cast<unsigned char>(raw[offset + i]);
        offset += len;
        return true;
    };
    auto parse_bool_byte = [](const std::string &v) -> tribool {
        if(v.empty())
            return tribool();
        const auto b = static_cast<unsigned char>(v[0]);
        if(b == 0x01)
            return tribool(true);
        if(b == 0x00)
            return tribool(false);
        return tribool();
    };
    auto split_addr = [](const std::string &address, std::string &host, std::string &port) -> bool {
        if(address.empty())
            return false;
        if(address.front() == '[')
        {
            const auto close = address.find(']');
            if(close == std::string::npos || close + 1 >= address.size() || address[close + 1] != ':')
                return false;
            host = address.substr(0, close + 1);
            port = address.substr(close + 2);
            return !host.empty() && !port.empty();
        }
        const auto p = address.rfind(':');
        if(p == std::string::npos || p == 0 || p + 1 >= address.size())
            return false;
        host = address.substr(0, p);
        port = address.substr(p + 1);
        return !host.empty() && !port.empty();
    };
    std::string hostname, add, port, sni, user, password;
    tribool scv, quic;
    string_size offset = 0;
    while(offset < raw.size())
    {
        uint64_t tag = 0, len = 0;
        if(!read_varint(offset, tag) || !read_varint(offset, len))
            return;
        if(offset + static_cast<string_size>(len) > raw.size())
            return;
        const std::string value = raw.substr(offset, static_cast<string_size>(len));
        offset += static_cast<string_size>(len);
        switch(tag)
        {
            case 0x01:
                hostname = value;
                break;
            case 0x02:
                if(add.empty() || port.empty())
                    split_addr(value, add, port);
                break;
            case 0x03:
                sni = value;
                break;
            case 0x05:
                user = value;
                break;
            case 0x06:
                password = value;
                break;
            case 0x07:
                scv = parse_bool_byte(value);
                break;
            case 0x09:
            {
                string_size protocol_off = 0;
                uint64_t proto = 0;
                if(read_varint(protocol_off, proto))
                {
                    if(proto == 0x02)
                        quic = tribool(true);
                    else if(proto == 0x01)
                        quic = tribool(false);
                }
                break;
            }
            case 0x0C:
                if(remarks.empty())
                    remarks = value;
                break;
            default:
                break;
        }
    }
    if(add.empty())
        add = hostname;
    if(port.empty())
        port = "443";
    if(sni.empty())
        sni = hostname;
    if(user.empty() || password.empty() || add.empty())
        return;
    if(remarks.empty())
        remarks = hostname.empty() ? (add + ":" + port) : hostname;

    trusttunnelConstruct(node, TRUSTTUNNEL_DEFAULT_GROUP, remarks, add, port, user, password, sni, {}, "", tribool(), tribool(), scv, quic, "", "");
}

void explodeTrustTunnel(std::string trusttunnel, Proxy &node)
{
    if(startsWith(trusttunnel, "tt://?"))
    {
        explodeTTDeepLink(trusttunnel, node);
        return;
    }
    trusttunnel = regReplace(trusttunnel, "(trusttunnel)://", "trusttunnel://");
    trusttunnel = regReplace(trusttunnel, "/\\?", "?", true, false);
    if(startsWith(trusttunnel, "trusttunnel://"))
        explodeStdTrustTunnel(trusttunnel, node);
}

// peer = (public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, allowed-ips = "0.0.0.0/0, ::/0", endpoint = engage.cloudflareclient.com:2408, client-id = 139/184/125),(public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, endpoint = engage.cloudflareclient.com:2408)
void parsePeers(Proxy &node, const std::string &data)
{
    auto peers = regGetAllMatch(data, R"(\((.*?)\))", true);
    if(peers.empty())
        return;
    auto peer = peers[0];
    auto peerdata = regGetAllMatch(peer, R"(([a-z-]+) ?= ?([^" ),]+|".*?"),? ?)", true);
    if(peerdata.size() % 2 != 0)
        return;
    for(size_t i = 0; i < peerdata.size(); i += 2)
    {
        auto key = peerdata[i];
        auto val = peerdata[i + 1];
        switch(hash_(key))
        {
        case "public-key"_hash:
            node.PublicKey = val;
            break;
        case "endpoint"_hash:
            node.Hostname = val.substr(0, val.rfind(':'));
            node.Port = to_int(val.substr(val.rfind(':') + 1));
            break;
        case "client-id"_hash:
            node.ClientId = val;
            break;
        case "allowed-ips"_hash:
            node.AllowedIPs = trimOf(val, '"');
            break;
        default:
            break;
        }
    }
}

static string_array splitLoonConfig(const std::string &config)
{
    string_array result;
    std::string current;
    bool in_quotes = false;
    int nesting_depth = 0;
    auto update_nesting = [&nesting_depth](char ch)
    {
        if(ch == '[' || ch == '{' || ch == '(')
            ++nesting_depth;
        else if((ch == ']' || ch == '}' || ch == ')') && nesting_depth > 0)
            --nesting_depth;
    };
    for(size_t i = 0; i < config.size(); ++i)
    {
        const char ch = config[i];
        if(ch == '"' && (i == 0 || config[i - 1] != '\\'))
            in_quotes = !in_quotes;
        if(!in_quotes)
        {
            if(ch == ',')
            {
                if(nesting_depth == 0)
                {
                    result.emplace_back(trim(current));
                    current.clear();
                    continue;
                }
            }
            else
                update_nesting(ch);
        }
        current.push_back(ch);
    }
    if(!current.empty())
        result.emplace_back(trim(current));
    return result;
}

static std::vector<std::string> parseLoonAlpn(const std::string &value)
{
    std::vector<std::string> alpn_list;
    for(const auto &item : split(value, ","))
    {
        const auto trimmed = trim(trimQuote(item));
        if(!trimmed.empty())
            alpn_list.emplace_back(trimmed);
    }
    return alpn_list;
}

// Loon puts a bare credential in the 4th field of vless/vmess/trojan lines; Surge puts username=/password= there.
// A Loon credential itself may contain '=', so this documented slot shape is the only way to tell the two dialects apart.
static bool isSurgeCredentialField(const std::string &field)
{
    const std::string value = toLower(trimQuote(trim(field)));
    return startsWith(value, "username=") || startsWith(value, "password=");
}

// Apply one xhttp option key to the node; accepts both the surge and the loon spellings.
// xhttp-mode/path/host stay with the caller since they feed the construct parameters.
// Host headers update the caller's host when it is not set explicitly.
static bool applyXhttpExtraOption(const std::string &key, const std::string &value, Proxy &node, std::string &host)
{
    switch(hash_(key))
    {
    case "xhttp-padding-bytes"_hash:
        node.XHTTPXPaddingBytes = value;
        return true;
    case "xhttp-padding-obfs"_hash:
    case "xhttp-padding-obfs-mode"_hash:
        node.XHTTPXPaddingObfsMode = tribool(value);
        return true;
    case "xhttp-padding-key"_hash:
        node.XHTTPXPaddingKey = value;
        return true;
    case "xhttp-padding-header"_hash:
        node.XHTTPXPaddingHeader = value;
        return true;
    case "xhttp-padding-placement"_hash:
        node.XHTTPXPaddingPlacement = value;
        return true;
    case "xhttp-padding-method"_hash:
        node.XHTTPXPaddingMethod = value;
        return true;
    case "xhttp-uplink-method"_hash:
        node.XHTTPUplinkHTTPMethod = value;
        return true;
    case "xhttp-min-posts-interval"_hash:
    case "xhttp-min-post-interval-ms"_hash:
        node.XHTTPScMinPostsIntervalMs = value;
        return true;
    case "xhttp-max-each-post-bytes"_hash:
    case "xhttp-max-post-bytes"_hash:
        node.XHTTPScMaxEachPostBytes = value;
        return true;
    case "xhttp-uplink-data-placement"_hash:
        node.XHTTPUplinkDataPlacement = value;
        return true;
    case "xhttp-uplink-data-key"_hash:
        node.XHTTPUplinkDataKey = value;
        return true;
    case "xhttp-uplink-chunk-size"_hash:
        node.XHTTPUplinkChunkSize = value;
        return true;
    case "xhttp-no-grpc-header"_hash:
        node.XHTTPNoGRPCHeader = tribool(value);
        return true;
    case "xhttp-session-placement"_hash:
    case "xhttp-session-id-placement"_hash:
        node.XHTTPSessionPlacement = value;
        return true;
    case "xhttp-session-key"_hash:
    case "xhttp-session-id-key"_hash:
        node.XHTTPSessionKey = value;
        return true;
    case "xhttp-session-table"_hash:
    case "xhttp-session-id-table"_hash:
        node.XHTTPSessionTable = value;
        return true;
    case "xhttp-session-length"_hash:
    case "xhttp-session-id-length"_hash:
        node.XHTTPSessionLength = value;
        return true;
    case "xhttp-seq-placement"_hash:
        node.XHTTPSeqPlacement = value;
        return true;
    case "xhttp-seq-key"_hash:
        node.XHTTPSeqKey = value;
        return true;
    case "xhttp-xmux-max-concurrency"_hash:
        node.XHTTPReuseMaxConcurrency = value;
        return true;
    case "xhttp-xmux-max-connections"_hash:
        node.XHTTPReuseMaxConnections = value;
        return true;
    case "xhttp-xmux-max-reuse-times"_hash:
        node.XHTTPReuseCMaxReuseTimes = value;
        return true;
    case "xhttp-xmux-max-request-times"_hash:
        node.XHTTPReuseHMaxRequestTimes = value;
        return true;
    case "xhttp-xmux-max-reusable-secs"_hash:
        node.XHTTPReuseHMaxReusableSecs = value;
        return true;
    case "xhttp-xmux-keep-alive"_hash:
        node.XHTTPReuseHKeepAlivePeriod = to_int(value);
        return true;
    case "xhttp-headers"_hash: // "Name:Value|Name:Value"
    case "xhttp-header"_hash: // loon: "Name: Value", repeatable
    {
        for(const auto &item : (key == "xhttp-header" ? std::vector<std::string>{value} : split(value, "|")))
        {
            const std::string entry = trim(item);
            const auto pos = entry.find(':');
            if(pos == std::string::npos)
                continue;
            const std::string name = trim(entry.substr(0, pos)), header_value = trim(entry.substr(pos + 1));
            if(name.empty())
                continue;
            if(toLower(name) == "host")
            {
                if(host.empty())
                    host = header_value;
                continue;
            }
            if(!node.XHTTPHeaders.empty())
                node.XHTTPHeaders += ";";
            node.XHTTPHeaders += urlEncode(name) + "=" + urlEncode(header_value);
        }
        return true;
    }
    default:
        return false;
    }
}

// Loon generic parameter table (server-dns/ip-mode/block-quic/tls-profile/...) shared by all protocols.
// Applied after the per-type construct so the values are not overwritten by construct parameters.
static void applyLoonExtraOptions(Proxy &node, const std::vector<std::string> &configs)
{
    for(const auto &item : configs)
    {
        const auto vArray = splitKeyValue(trim(item), "=");
        if(vArray.size() != 2)
            continue;
        const std::string key = toLower(trim(vArray[0]));
        const std::string value = trimQuote(trim(vArray[1]));
        switch(hash_(key))
        {
        case "block-quic"_hash:
            node.AnyTLSBlockQUIC = value;
            break;
        case "ip-mode"_hash:
            node.IPVersion = value;
            break;
        case "server-dns"_hash:
            // WireGuard's DnsServers hold tunnel DNS (dns=/dnsv6=); the Snell case already collected the value
            if(!node.DnsServers.empty() || node.Type == ProxyType::WireGuard)
                break;
            for(const auto &y : split(value, ","))
            {
                const std::string trimmed = trim(y);
                if(!trimmed.empty())
                    node.DnsServers.emplace_back(trimmed);
            }
            break;
        case "tls-profile"_hash:
            node.ClientFingerprint = value;
            break;
        case "client-fingerprint"_hash:
            node.ClientFingerprint = value;
            break;
        case "server-cert-verify-name"_hash:
            node.NameCertVerify = value;
            break;
        case "always-use-connect"_hash:
            node.AlwaysUseConnect = value;
            break;
        case "udp-over-tcp"_hash:
            // QX supports true/sp.v1/sp.v2 for shadowsocks; keep the version instead of letting the generic tribool parse drop it
            if(value == "sp.v1")
            {
                node.UDPoverTCP = true;
                node.UDPOverTCPVersion = 1;
            }
            else if(value == "sp.v2")
            {
                node.UDPoverTCP = true;
                node.UDPOverTCPVersion = 2;
            }
            else
                node.UDPoverTCP = value;
            break;
        case "shadow-tls-password"_hash:
            node.ObfsPassword = value;
            break;
        case "shadow-tls-version"_hash:
            node.ObfsVersion = to_int(value);
            break;
        case "shadow-tls-sni"_hash:
            node.Host = value;
            break;
        case "udp-port"_hash:
            node.UDPPort = to_int(value);
            break;
        case "max-stream-count"_hash:
            node.MaxStreams = to_int(value);
            break;
        case "ech-config"_hash:
            node.EchConfig = value;
            break;
        case "idle-session-timeout"_hash:
            node.IdleSessionTimeout = to_int(value);
            break;
        case "public-key"_hash: // REALITY keys shared by anytls/vmess/vless; per-type cases may store the same values earlier
            node.PublicKey = value;
            break;
        case "short-id"_hash:
            node.ShortID = value;
            break;
        default:
            break;
        }
    }
}

// Parse "name = type, server, port, ..." profiles in either the Surge or the Loon dialect:
// Surge writes the credential as username=/password=, Loon puts a bare credential in that slot (and a credential may contain '='),
// while the parameter vocabularies of the two overlap, so every type below accepts both spellings. QX-style lines ride in the default case.
bool explodeNamedConfig(std::string content, std::vector<Proxy> &nodes)
{
    std::multimap<std::string, std::string> proxies;
    uint32_t i, index = nodes.size();
    const auto original_size = index;
    INIReader ini;
    /*
    if(!strFind(content, "[Proxy]"))
        return false;
    */
    ini.store_isolated_line = true;
    ini.keep_empty_section = false;
    ini.allow_dup_section_titles = true;
    ini.set_isolated_items_section("Proxy");
    ini.add_direct_save_section("Proxy");
    // Quantumult X full configs keep the local servers in [server_local]; treat that section as the Proxy list.
    // The official sample.conf also mentions [server_local] inside comment lines, so replace every occurrence.
    if(regFind(content, R"((?i)\[server_local\])"))
        content = regReplace(content, R"((?i)\[server_local\])", "[Proxy]");
    if(content.find("[Proxy]") != content.npos)
        content = regReplace(content, R"(^[\S\s]*?^\[)", "[", false);
    ini.parse(content);
    if(!ini.section_exist("Proxy"))
        return false;
    ini.enter_section("Proxy");
    ini.get_items(proxies);
    const std::string proxystr = "(.*?)\\s*=\\s*(.*)";
    for(auto &x : proxies)
    {
        std::string remarks, server, port, method, username, password, sni; //common
        std::string plugin, pluginopts, pluginopts_mode, pluginopts_host, mod_url, mod_md5; //ss
        std::string id, uuid, net, tls, host, edge, path, fp, flow, shortid, alpn, congestion_controller; //v2
        std::string protocol, protoparam, obfs_param; //ssr
        std::string section, ip, ipv6, private_key, public_key, mtu, test_url, client_id, peer, keepalive; //wireguard
        std::string peer_data, psk, allowed_ips; //wireguard (loon)
        string_array reserved;
        std::string type, fingerprint, encryption, mode, name_cert_verify, encoded_headers; //vless
        std::string up, down, ports, hop_interval; //hysteria2/surfboard
        std::string obfs, obfs_password, gecko_password; //hysteria2 obfs
        std::string tls_pubkey_sha256;
        std::string idle_session_check_interval, idle_session_timeout, min_idle_session, padding_scheme, ip_version; //anytls
        string_array dns_servers;
        string_multimap wireguard_config;
        std::string version, aead = "1";
        std::string itemName, itemVal, config;
        std::vector<std::string> configs, vArray, headers, header;
        std::vector<std::string> alpn_list;
        tribool udp, tfo, scv, tls13, reuse, v2ray_http_upgrade;
        std::string underlying_proxy, clientFingerprint, traffic_pattern; // traffic_pattern: mieru
        size_t option_start = 3;
        Proxy node;
        /*
        remarks = regReplace(x.second, proxystr, "$1");
        configs = split(regReplace(x.second, proxystr, "$2"), ",");
        */
        regGetMatch(x.second, proxystr, 3, 0, &remarks, &config);
        configs = splitLoonConfig(config);
        if(configs.empty())
            continue;
        // loon writes type names such as "VMess"/"Snell", surge uses lowercase
        const std::string line_type = toLower(trim(configs[0]));
        // tailscale lines carry options only ("tailscale,hostname=..."), all other types need server/port
        if(configs.size() < 3 && !(configs.size() == 2 && line_type == "tailscale"))
            continue;
        switch(hash_(line_type))
        {
        case "direct"_hash:
        case "reject"_hash:
        case "reject-tinygif"_hash:
            continue;
        case "custom"_hash: //surge 2 style custom proxy
            //remove module detection to speed up parsing and compatible with broken module
            /*
            mod_url = trim(configs[5]);
            if(parsedMD5.count(mod_url) > 0)
            {
                mod_md5 = parsedMD5[mod_url]; //read calculated MD5 from map
            }
            else
            {
                mod_md5 = getMD5(webGet(mod_url)); //retrieve module and calculate MD5
                parsedMD5.insert(std::pair<std::string, std::string>(mod_url, mod_md5)); //save unrecognized module MD5 to map
            }
            */
            //if(mod_md5 == modSSMD5) //is SSEncrypt module
        {
            if(configs.size() < 5)
                continue;
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            method = trim(configs[3]);
            password = trim(configs[4]);

            for(i = 6; i < configs.size(); i++)
            {
                vArray = split(configs[i], "=");
                if(vArray.size() < 2)
                    continue;
                itemName = trim(vArray[0]);
                itemVal = trim(vArray[1]);
                switch(hash_(itemName))
                {
                case "obfs"_hash:
                    plugin = "simple-obfs";
                    pluginopts_mode = itemVal;
                    break;
                case "obfs-host"_hash:
                    pluginopts_host = itemVal;
                    break;
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                    tfo = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                default:
                    continue;
                }
            }
            if(!plugin.empty())
            {
                pluginopts = "obfs=" + pluginopts_mode;
                pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
            }

            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts, udp, tfo, scv, tribool(), underlying_proxy);
        }
            //else
            //    continue;
        break;
        case "ss"_hash: // surge 3 style ss proxy
        case "shadowsocks"_hash: // loon style ss proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            option_start = 3;
            if(configs.size() > 3 && configs[3].find('=') == std::string::npos)
            {
                method = trim(configs[3]); // Loon: method, then password
                option_start = 4;
                if(configs.size() > 4)
                {
                    password = trimQuote(trim(configs[4]));
                    option_start = 5;
                }
            }
            for(i = option_start; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "encrypt-method"_hash:
                    method = itemVal;
                    break;
                case "password"_hash:
                    password = itemVal;
                    break;
                case "obfs"_hash:
                case "obfs-name"_hash:
                    plugin = "simple-obfs";
                    pluginopts_mode = itemVal;
                    break;
                case "obfs-host"_hash:
                    pluginopts_host = itemVal;
                    break;
                case "obfs-uri"_hash:
                    path = itemVal;
                    break;
                case "udp-relay"_hash:
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                default:
                    continue;
                }
            }
            if(!plugin.empty())
            {
                pluginopts = "obfs=" + pluginopts_mode;
                pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
                if(!path.empty())
                    pluginopts += ";obfs-uri=" + path;
            }

            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts, udp, tfo, scv, tribool(), underlying_proxy);
            break;
        case "shadowsocksr"_hash: // loon style ssr proxy
            if(configs.size() < 5)
                continue;
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            option_start = 3;
            if(configs.size() > 3 && configs[3].find('=') == std::string::npos)
            {
                method = trim(configs[3]); // Loon: method, then password
                option_start = 4;
                if(configs.size() > 4)
                {
                    password = trimQuote(trim(configs[4]));
                    option_start = 5;
                }
            }
            for(i = option_start; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "protocol"_hash:
                    protocol = itemVal;
                    break;
                case "protocol-param"_hash:
                    protoparam = itemVal;
                    break;
                case "obfs"_hash:
                    obfs = itemVal;
                    break;
                case "obfs-param"_hash:
                    obfs_param = itemVal;
                    break;
                case "udp-relay"_hash:
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                default:
                    continue;
                }
            }

            ssrConstruct(node, SSR_DEFAULT_GROUP, remarks, server, port, protocol, method, obfs, password, obfs_param, protoparam, udp, tfo, scv, underlying_proxy);
            break;
        case "socks5"_hash: // surge/loon style socks5 proxy
        case "socks5-tls"_hash: // surfboard style socks5-tls proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            {
                bool over_tls = line_type == "socks5-tls";
                option_start = 3;
                if(configs.size() > 3 && configs[3].find('=') == std::string::npos)
                {
                    username = trimQuote(trim(configs[3])); // Loon/Surfboard place user and password here
                    option_start = 4;
                    if(configs.size() > 4 && configs[4].find('=') == std::string::npos)
                    {
                        password = trimQuote(trim(configs[4]));
                        option_start = 5;
                    }
                }
                for(i = option_start; i < configs.size(); i++)
                {
                    vArray = splitKeyValue(configs[i], "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = toLower(trim(vArray[0]));
                    itemVal = trimQuote(trim(vArray[1]));
                    switch(hash_(itemName))
                    {
                    case "username"_hash:
                        username = itemVal;
                        break;
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "over-tls"_hash:
                        over_tls = tribool(itemVal).get(false);
                        break;
                    case "udp-relay"_hash:
                    case "udp"_hash:
                        udp = itemVal;
                        break;
                    case "tfo"_hash:
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "skip-cert-verify"_hash:
                    case "skip-common-name-verify"_hash:
                        scv = itemVal;
                        break;
                    case "sni"_hash:
                    case "tls-name"_hash:
                        sni = itemVal;
                        break;
                    case "server-cert-fingerprint-sha256"_hash:
                    case "tls-cert-sha256"_hash:
                    case "fingerprint"_hash:
                        fingerprint = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        tls_pubkey_sha256 = itemVal;
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(!tls_pubkey_sha256.empty())
                    node.TLSPubkeySha256 = tls_pubkey_sha256;
                socksConstruct(node, SOCKS_DEFAULT_GROUP, remarks, server, port, username, password, udp, tfo, scv, underlying_proxy, "", over_tls, fingerprint, "", "", sni);
            }
            break;
        case "vmess"_hash: // surge/loon style vmess proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            net = "tcp";
            method = "auto";
            option_start = 3;
            if(configs.size() > 3 && !isSurgeCredentialField(configs[3]))
            {
                method = trim(configs[3]); // Loon: cipher, then uuid
                aead = "0";
                option_start = 4;
                if(configs.size() > 4)
                {
                    id = trimQuote(trim(configs[4]));
                    option_start = 5;
                }
            }
            for(i = option_start; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "username"_hash:
                    id = itemVal;
                    break;
                case "ws"_hash:
                    net = itemVal == "true" ? "ws" : "tcp";
                    break;
                case "ws-http-upgrade"_hash:
                    v2ray_http_upgrade = itemVal;
                    break;
                case "transport"_hash:
                    net = itemVal.empty() ? "tcp" : itemVal;
                    break;
                case "xhttp-mode"_hash:
                    node.GRPCMode = itemVal;
                    break;
                case "public-key"_hash:
                    node.PublicKey = itemVal;
                    break;
                case "short-id"_hash:
                    node.ShortID = itemVal;
                    break;
                case "tls"_hash:
                    tls = itemVal == "true" ? "tls" : "";
                    break;
                case "over-tls"_hash:
                    tls = tribool(itemVal).get(false) ? "tls" : "";
                    break;
                case "ws-path"_hash:
                case "path"_hash:
                    path = itemVal;
                    break;
                case "obfs-host"_hash:
                case "host"_hash:
                    host = itemVal;
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    sni = itemVal;
                    break;
                case "ws-headers"_hash:
                    headers = split(itemVal, "|");
                    for(auto &y : headers)
                    {
                        header = split(trim(y), ":");
                        if(header.size() != 2)
                            continue;
                        else if(regMatch(header[0], "(?i)host"))
                            host = trimQuote(header[1]);
                        else if(regMatch(header[0], "(?i)edge"))
                            edge = trimQuote(header[1]);
                    }
                    break;
                case "udp-relay"_hash:
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                case "skip-common-name-verify"_hash:
                    scv = itemVal;
                    break;
                case "tls13"_hash:
                    tls13 = itemVal;
                    break;
                case "server-cert-fingerprint-sha256"_hash:
                case "tls-cert-sha256"_hash:
                case "fingerprint"_hash:
                    fingerprint = itemVal;
                    break;
                case "tls-pubkey-sha256"_hash:
                    tls_pubkey_sha256 = itemVal;
                    break;
                case "client-fingerprint"_hash:
                    clientFingerprint = itemVal;
                    break;
                case "alpn"_hash:
                    alpn_list = parseLoonAlpn(itemVal);
                    break;
                case "alterid"_hash:
                    aead = itemVal;
                    break;
                case "vmess-aead"_hash:
                    aead = itemVal == "true" ? "0" : "1";
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                default:
                    if(applyXhttpExtraOption(itemName, itemVal, node, host))
                        break;
                    continue;
                }
            }
            if(!tls_pubkey_sha256.empty())
                node.TLSPubkeySha256 = tls_pubkey_sha256;

            vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, server, port, "", id, aead, net, method, path, host, edge, tls, sni, alpn_list, udp, tfo, scv, tls13, underlying_proxy, fingerprint, clientFingerprint, v2ray_http_upgrade);
            break;
        case "http"_hash: // http proxy (surge/loon)
        case "https"_hash: // surfboard style https proxy
        case "h2-connect"_hash: // surge http/2 connect proxy (mac 6.6.0+)
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            tls = (line_type == "https" || line_type == "h2-connect") ? "tls" : "";
            option_start = 3;
            if(configs.size() > 3 && configs[3].find('=') == std::string::npos)
            {
                username = trimQuote(trim(configs[3])); // Loon/Surfboard place user and password here
                option_start = 4;
                if(configs.size() > 4 && configs[4].find('=') == std::string::npos)
                {
                    password = trimQuote(trim(configs[4]));
                    option_start = 5;
                }
            }
            for(i = option_start; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "username"_hash:
                    username = itemVal;
                    break;
                case "password"_hash:
                    password = itemVal;
                    break;
                case "tls"_hash:
                    if(itemVal == "true")
                        tls = "tls";
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    sni = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                case "skip-common-name-verify"_hash:
                    scv = itemVal;
                    break;
                case "server-cert-fingerprint-sha256"_hash:
                case "tls-cert-sha256"_hash:
                case "fingerprint"_hash:
                    fingerprint = itemVal;
                    break;
                case "tls-pubkey-sha256"_hash:
                    tls_pubkey_sha256 = itemVal;
                    break;
                case "udp-relay"_hash:
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                case "headers"_hash:
                    node.CustomHeaders = itemVal;
                    break;
                case "max-streams"_hash:
                    node.MaxStreams = to_int(itemVal);
                    break;
                case "always-use-connect"_hash:
                    node.AlwaysUseConnect = itemVal;
                    break;
                case "client-fingerprint"_hash:
                    node.ClientFingerprint = itemVal;
                    break;
                case "server-cert-verify-name"_hash:
                    node.NameCertVerify = itemVal;
                    break;
                case "alpn"_hash:
                    node.AlpnList = parseLoonAlpn(itemVal);
                    break;
                default:
                    continue;
                }
            }
            if(!tls_pubkey_sha256.empty())
                node.TLSPubkeySha256 = tls_pubkey_sha256;

            httpConstruct(node, HTTP_DEFAULT_GROUP, remarks, server, port, username, password, tls == "tls", tfo, scv, tribool(), underlying_proxy, "", fingerprint, "", "", sni, udp);
            if(line_type == "h2-connect")
                node.Type = ProxyType::H2Connect;
            break;
        case "trojan"_hash: // surge/loon style trojan proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            net = "tcp";
            option_start = 3;
            if(configs.size() > 3 && !isSurgeCredentialField(configs[3]))
            {
                password = trimQuote(trim(configs[3])); // Loon places the password here
                option_start = 4;
            }
            for(i = option_start; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "password"_hash:
                    password = itemVal;
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    sni = itemVal;
                    if(host.empty())
                        host = itemVal;
                    break;
                case "transport"_hash:
                    net = itemVal.empty() ? "tcp" : itemVal;
                    break;
                case "ws"_hash:
                    net = itemVal == "true" ? "ws" : "tcp";
                    break;
                case "ws-http-upgrade"_hash:
                    v2ray_http_upgrade = itemVal;
                    break;
                case "ws-path"_hash:
                case "path"_hash:
                    path = itemVal;
                    break;
                case "host"_hash:
                    host = itemVal;
                    break;
                case "ws-headers"_hash:
                    headers = split(itemVal, "|");
                    for(auto &y : headers)
                    {
                        header = split(trim(y), ":");
                        if(header.size() != 2)
                            continue;
                        else if(regMatch(header[0], "(?i)host"))
                            host = trimQuote(header[1]);
                    }
                    break;
                case "udp-relay"_hash:
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                case "skip-common-name-verify"_hash:
                    scv = itemVal;
                    break;
                case "tls13"_hash:
                    tls13 = itemVal;
                    break;
                case "server-cert-fingerprint-sha256"_hash:
                case "tls-cert-sha256"_hash:
                case "fingerprint"_hash:
                    fingerprint = itemVal;
                    break;
                case "tls-pubkey-sha256"_hash:
                    tls_pubkey_sha256 = itemVal;
                    break;
                case "client-fingerprint"_hash:
                    clientFingerprint = itemVal;
                    break;
                case "alpn"_hash:
                    alpn_list = parseLoonAlpn(itemVal);
                    break;
                case "xhttp-mode"_hash:
                    node.GRPCMode = itemVal;
                    break;
                case "public-key"_hash:
                    node.PublicKey = itemVal;
                    break;
                case "short-id"_hash:
                    node.ShortID = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                default:
                    if(applyXhttpExtraOption(itemName, itemVal, node, host))
                        break;
                    continue;
                }
            }
            if(!fingerprint.empty())
                node.Fingerprint = fingerprint;
            if(!tls_pubkey_sha256.empty())
                node.TLSPubkeySha256 = tls_pubkey_sha256;

            trojanConstruct(node, TROJAN_DEFAULT_GROUP, remarks, server, port, password, net, host, path, clientFingerprint, sni, alpn_list, true, udp, tfo, scv, tls13, underlying_proxy, v2ray_http_upgrade);
            break;
        case "snell"_hash:
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            option_start = 3;
            if(configs.size() > 3)
            {
                // Loon places the PSK in the 4th field (bare or psk=...); Surge writes psk=...
                const std::string slot = toLower(trimQuote(trim(configs[3])));
                if(!startsWith(slot, "psk="))
                {
                    password = trimQuote(trim(configs[3]));
                    option_start = 4;
                }
            }
            for(i = option_start; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "psk"_hash:
                    password = itemVal;
                    break;
                case "obfs"_hash:
                case "obfs-name"_hash:
                    plugin = itemVal;
                    break;
                case "obfs-host"_hash:
                    host = itemVal;
                    break;
                case "obfs-uri"_hash:
                    path = itemVal;
                    break;
                case "udp-relay"_hash:
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "udp-port"_hash:
                    node.UDPPort = to_int(itemVal);
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                case "skip-common-name-verify"_hash:
                    scv = itemVal;
                    break;
                case "version"_hash:
                    version = itemVal;
                    break;
                case "reuse"_hash:
                    node.Reuse = tribool(itemVal);
                    break;
                case "mode"_hash: // snell v6
                    node.SnellMode = itemVal;
                    break;
                case "block-quic"_hash:
                    node.AnyTLSBlockQUIC = itemVal;
                    break;
                case "ip-mode"_hash:
                    node.IPVersion = itemVal;
                    break;
                case "server-dns"_hash:
                {
                    const std::string servers = trimQuote(itemVal);
                    for(const auto &y : split(servers, ","))
                    {
                        const auto trimmed = trim(y);
                        if(!trimmed.empty())
                            dns_servers.emplace_back(trimmed);
                    }
                    break;
                }
                case "shadow-tls-password"_hash:
                    node.ObfsPassword = itemVal;
                    if(plugin.empty())
                        plugin = "shadow-tls";
                    break;
                case "shadow-tls-version"_hash:
                    node.ObfsVersion = to_int(itemVal);
                    break;
                case "shadow-tls-sni"_hash:
                    host = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                default:
                    continue;
                }
            }
            if(plugin == "http" && !path.empty())
                node.Path = path;
            if(!dns_servers.empty())
                node.DnsServers = dns_servers;

            snellConstruct(node, SNELL_DEFAULT_GROUP, remarks, server, port, password, plugin, host, to_int(version, 0), udp, tfo, scv, underlying_proxy);
            break;
        case "mieru"_hash: // loon style mieru proxy
            // https://nsloon.app/docs/Node/#mieru: mieru,server,port,"username","password",optional params
            if(configs.size() < 5)
                continue;
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            username = trimQuote(trim(configs[3]));
            password = trimQuote(trim(configs[4]));
            for(i = 5; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "udp"_hash:
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "traffic-pattern"_hash: // base64, keeps the trailing '=' padding
                    traffic_pattern = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                default:
                    break; // generic keys (block-quic/ip-mode/server-dns/...) land in applyLoonExtraOptions
                }
            }
            mieruConstruct(node, MIERU_DEFAULT_GROUP, remarks, port, password, server, "", username, "", "", udp, tfo, scv, tls13, underlying_proxy, "", "", traffic_pattern);
            break;
        case "wireguard"_hash:
            for (i = 1; i < configs.size(); i++)
            {
                vArray = splitKeyValue(trim(configs[i]), "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "section-name"_hash:
                    section = itemVal;
                    break;
                case "test-url"_hash:
                    test_url = itemVal;
                    break;
                case "interface-ip"_hash:
                case "self-ip"_hash:
                    ip = itemVal;
                    break;
                case "interface-ipv6"_hash:
                case "self-ip-v6"_hash:
                    ipv6 = itemVal;
                    break;
                case "private-key"_hash:
                    private_key = itemVal;
                    break;
                case "dns"_hash:
                case "dnsv6"_hash:
                case "dns-server"_hash:
                    for(const auto &y : split(itemVal, ","))
                        dns_servers.emplace_back(trim(y));
                    break;
                case "mtu"_hash:
                    mtu = itemVal;
                    break;
                case "keepalive"_hash:
                case "keeyalive"_hash:
                    keepalive = itemVal;
                    break;
                case "peers"_hash:
                    peer_data = trim(itemVal);
                    break;
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                }
            }
            if(!section.empty()) // surge keeps the rest in a [WireGuard xxx] section
            {
                ini.get_items("WireGuard " + section, wireguard_config);
                if(wireguard_config.empty())
                    continue;
                for (auto &c : wireguard_config)
                {
                    itemName = trim(c.first);
                    itemVal = trim(c.second);
                    switch(hash_(itemName))
                    {
                    case "self-ip"_hash:
                        ip = itemVal;
                        break;
                    case "self-ip-v6"_hash:
                        ipv6 = itemVal;
                        break;
                    case "private-key"_hash:
                        private_key = itemVal;
                        break;
                    case "dns-server"_hash:
                        vArray = split(itemVal, ",");
                        for (auto &y : vArray)
                            dns_servers.emplace_back(trim(y));
                        break;
                    case "mtu"_hash:
                        mtu = itemVal;
                        break;
                    case "peer"_hash:
                        peer = itemVal;
                        break;
                    case "keepalive"_hash:
                        keepalive = itemVal;
                        break;
                    }
                }
            }
            if(!peer_data.empty()) // loon keeps the peer inline as peers={...}
            {
                auto peer_matches = regGetAllMatch(peer_data, R"(\{(.*?)\})", true);
                if(!peer_matches.empty())
                {
                    for(const auto &peer_field : splitLoonConfig(peer_matches[0]))
                    {
                        auto pos = peer_field.find('=');
                        if(pos == std::string::npos)
                            continue;
                        itemName = toLower(trim(peer_field.substr(0, pos)));
                        itemVal = trimQuote(trim(peer_field.substr(pos + 1)));
                        switch(hash_(itemName))
                        {
                        case "public-key"_hash:
                            public_key = itemVal;
                            break;
                        case "preshared-key"_hash:
                            psk = itemVal;
                            break;
                        case "allowed-ips"_hash:
                            allowed_ips = itemVal;
                            break;
                        case "endpoint"_hash:
                            if(itemVal.rfind(':') != std::string::npos)
                            {
                                server = itemVal.substr(0, itemVal.rfind(':'));
                                port = itemVal.substr(itemVal.rfind(':') + 1);
                            }
                            break;
                        case "reserved"_hash:
                        {
                            auto reserved_value = trimOf(itemVal, '[', true, false);
                            reserved_value = trimOf(reserved_value, ']', false, true);
                            for(const auto &item : split(reserved_value, ","))
                            {
                                const auto trimmed = trim(item);
                                if(!trimmed.empty())
                                    reserved.emplace_back(trimmed);
                            }
                            break;
                        }
                        default:
                            break;
                        }
                    }
                }
            }
            if(section.empty() && peer_data.empty() && private_key.empty())
                continue;

            wireguardConstruct(node, WG_DEFAULT_GROUP, remarks, server, port.empty() ? "0" : port, ip, ipv6, private_key, public_key, psk, dns_servers, mtu, keepalive, test_url, "", udp, underlying_proxy, reserved, {}, "", tribool(), allowed_ips);
            if(!peer.empty())
                parsePeers(node, peer);
            break;
        case "tailscale"_hash: // loon: "name = tailscale, key=value, ..." (no server/port slot)
            node.Type = ProxyType::Tailscale;
            node.Group = TAILSCALE_DEFAULT_GROUP;
            node.Remark = remarks;
            for(i = 1; i < configs.size(); i++)
            {
                vArray = splitKeyValue(trim(configs[i]), "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "auth-key"_hash:
                    node.TailscaleAuthKey = itemVal;
                    break;
                case "control-url"_hash:
                    node.TailscaleControlURL = itemVal;
                    break;
                case "hostname"_hash:
                    node.Hostname = itemVal;
                    break;
                case "exit-node"_hash:
                    node.TailscaleExitNode = itemVal;
                    break;
                case "accept-routes"_hash:
                    node.TailscaleAcceptRoutes = itemVal;
                    break;
                case "accept-dns"_hash:
                    node.TailscaleAcceptDNS = itemVal;
                    break;
                case "magic-dns"_hash:
                    node.TailscaleMagicDNS = itemVal;
                    break;
                case "allow-inbound"_hash:
                    node.TailscaleAllowInbound = itemVal;
                    break;
                case "advertise-exit-node"_hash:
                    node.TailscaleAdvertiseExitNode = itemVal;
                    break;
                case "exit-fake-ip"_hash:
                    node.TailscaleExitFakeIP = itemVal;
                    break;
                case "path-mode"_hash:
                    node.TailscalePathMode = itemVal;
                    break;
                case "mtu"_hash:
                    node.Mtu = to_int(itemVal);
                    break;
                case "udp"_hash:
                case "udp-relay"_hash:
                    node.UDP = itemVal;
                    break;
                default:
                    break; // generic keys (block-quic/ip-mode/server-dns/...) land in applyLoonExtraOptions
                }
            }
            break;
        case "anytls"_hash:
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            option_start = 3;
            if(configs.size() > 3 && !isSurgeCredentialField(configs[3]))
            {
                password = trimQuote(trim(configs[3])); // both dialects may place the password here
                option_start = 4;
            }
            for(i = option_start; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if(vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "password"_hash:
                    password = itemVal;
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    sni = itemVal;
                    break;
                case "alpn"_hash:
                    alpn_list = parseLoonAlpn(itemVal);
                    break;
                case "server-cert-fingerprint-sha256"_hash:
                case "tls-cert-sha256"_hash:
                case "fingerprint"_hash:
                    fingerprint = itemVal;
                    break;
                case "tls-pubkey-sha256"_hash:
                    tls_pubkey_sha256 = itemVal;
                    break;
                case "idle-session-check-interval"_hash:
                    idle_session_check_interval = itemVal;
                    break;
                case "idle-session-timeout"_hash:
                    idle_session_timeout = itemVal;
                    break;
                case "min-idle-session"_hash:
                    min_idle_session = itemVal;
                    break;
                case "padding-scheme"_hash:
                    padding_scheme = itemVal;
                    break;
                case "ip-version"_hash:
                    ip_version = itemVal;
                    break;
                case "udp-relay"_hash:
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                case "skip-common-name-verify"_hash:
                    scv = itemVal;
                    break;
                case "tls13"_hash:
                    tls13 = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                case "reuse"_hash:
                    reuse = itemVal;
                    break;
                case "block-quic"_hash:
                    node.AnyTLSBlockQUIC = itemVal;
                    break;
                default:
                    continue;
                }
            }
            if(!tls_pubkey_sha256.empty())
                node.TLSPubkeySha256 = tls_pubkey_sha256;

            anyTLSConstruct(node, ANYTLS_DEFAULT_GROUP, remarks, server, port, password, sni, alpn_list, fingerprint, idle_session_check_interval, idle_session_timeout, min_idle_session, tfo, scv, tls13, underlying_proxy, padding_scheme, ip_version, reuse, udp);
            break;
        case "hysteria"_hash:
        case "hysteria2"_hash:
            server = trim(configs[1]);
            port = trim(configs[2]);
            if (port == "0")
                continue;
            option_start = 3;
            if(configs.size() > 3 && !isSurgeCredentialField(configs[3]))
            {
                password = trimQuote(trim(configs[3])); // Loon places the password here
                option_start = 4;
            }
            for (i = option_start; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if (vArray.size() != 2)
                    continue;
                itemName = toLower(trim(vArray[0]));
                itemVal = trimQuote(trim(vArray[1]));
                switch (hash_(itemName))
                {
                case "password"_hash:
                    password = itemVal;
                    break;
                case "download-bandwidth"_hash:
                    down = itemVal;
                    break;
                case "upload-bandwidth"_hash:
                    up = itemVal;
                    break;
                case "port-hopping"_hash:
                    ports = trimQuote(itemVal);
                    break;
                case "ports"_hash:
                    ports = itemVal;
                    break;
                case "server-ports"_hash: // loon, colon ranges like "20000:20100"
                    ports = replaceAllDistinct(trimQuote(itemVal), ":", "-");
                    break;
                case "port-hopping-interval"_hash:
                case "hop-interval"_hash: // loon
                    hop_interval = itemVal;
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    sni = itemVal;
                    break;
                case "server-cert-fingerprint-sha256"_hash:
                case "tls-cert-sha256"_hash:
                case "fingerprint"_hash:
                    fingerprint = itemVal;
                    break;
                case "tls-pubkey-sha256"_hash:
                    tls_pubkey_sha256 = itemVal;
                    break;
                case "alpn"_hash:
                    alpn_list = parseLoonAlpn(itemVal);
                    break;
                case "udp-relay"_hash:
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                case "skip-common-name-verify"_hash:
                    scv = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                case "salamander-password"_hash:
                    obfs = "salamander";
                    obfs_password = itemVal;
                    break;
                case "obfs-password"_hash:
                    obfs_password = itemVal;
                    break;
                case "gecko-password"_hash:
                    gecko_password = itemVal;
                    break;
                default:
                    continue;
                }
            }
            if(!gecko_password.empty())
                node.GeckoPassword = gecko_password;
            if(!tls_pubkey_sha256.empty())
                node.TLSPubkeySha256 = tls_pubkey_sha256;

            hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, remarks, server, port, ports, up, down, password, "", obfs, obfs_password, sni, fingerprint, "", "", "", hop_interval, "", "", "", "", "", "", udp, tfo, scv, underlying_proxy, alpn_list);
            break;
        case "tuic-v5"_hash:
        case "tuic"_hash:
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            for(i = 3; i < configs.size(); i++)
            {
                vArray = splitKeyValue(configs[i], "=");
                if(vArray.size() != 2)
                    continue;
                itemName = trim(vArray[0]);
                itemVal = trim(vArray[1]);
                switch(hash_(itemName))
                {
                case "password"_hash:
                    password = itemVal;
                    break;
                case "uuid"_hash:
                    uuid = itemVal;
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    sni = itemVal;
                    break;
                case "alpn"_hash:
                    alpn = itemVal;
                    break;
                case "congestion-controller"_hash:
                    congestion_controller = itemVal;
                    break;
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                case "skip-common-name-verify"_hash:
                    scv = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                default:
                    continue;
                }
            }

            TUICConstruct(node, TUIC_DEFAULT_GROUP, remarks, server, port, uuid, password, "", "", alpn, "", "", "", "", congestion_controller, "", "", sni, "", "", "", tfo, scv, underlying_proxy, tribool(), 0);
            node.UDP.define(udp);
            break;
        case "vless"_hash: // surge/loon style vless proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            net = "tcp";
            option_start = 3;
            if(configs.size() > 3 && !isSurgeCredentialField(configs[3]))
            {
                uuid = trimQuote(trim(configs[3])); // Loon places the uuid here
                option_start = 4;
            }
            for(i = option_start; i < configs.size(); i++)
            {
                vArray = splitKeyValue(trim(configs[i]), "=");
                if(vArray.size() != 2)
                    continue;
                itemName = trim(vArray[0]);
                itemVal = trimQuote(trim(vArray[1]));
                switch(hash_(itemName))
                {
                case "username"_hash:
                    uuid = itemVal;
                    break;
                case "flow"_hash:
                    flow = itemVal;
                    break;
                case "encryption"_hash:
                    encryption = itemVal;
                    break;
                case "reality-public-key"_hash:
                case "public-key"_hash:
                    public_key = itemVal;
                    break;
                case "reality-short-id"_hash:
                case "short-id"_hash:
                    shortid = itemVal;
                    break;
                case "tls"_hash:
                    tls = itemVal == "true" ? "tls" : "";
                    break;
                case "over-tls"_hash:
                    tls = tribool(itemVal).get(false) ? "tls" : "";
                    break;
                case "transport"_hash:
                    net = itemVal.empty() ? "tcp" : itemVal;
                    break;
                case "ws"_hash:
                    if(itemVal == "true")
                        net = "ws";
                    break;
                case "ws-http-upgrade"_hash:
                    v2ray_http_upgrade = itemVal;
                    break;
                case "ws-path"_hash:
                case "path"_hash:
                    path = itemVal;
                    break;
                case "host"_hash:
                    host = itemVal;
                    break;
                case "ws-headers"_hash:
                    headers = split(itemVal, "|");
                    for(auto &y : headers)
                    {
                        header = splitKeyValue(trim(y), ":");
                        if(header.size() != 2)
                            continue;
                        else if(regMatch(header[0], "(?i)host"))
                            host = trim(header[1]);
                        else if(regMatch(header[0], "(?i)edge"))
                            edge = trim(header[1]);
                        else
                        {
                            if(!encoded_headers.empty())
                                encoded_headers += ";";
                            encoded_headers += urlEncode(trim(header[0])) + "=" + urlEncode(trim(header[1]));
                        }
                    }
                    break;
                case "grpc"_hash:
                    if(itemVal == "true")
                        net = "grpc";
                    break;
                case "grpc-service-name"_hash:
                    path = itemVal;
                    break;
                case "grpc-mode"_hash:
                    mode = itemVal;
                    break;
                case "grpc-authority"_hash:
                    host = itemVal;
                    break;
                case "xhttp"_hash:
                    if(itemVal == "true")
                        net = "xhttp";
                    break;
                case "xhttp-path"_hash:
                    path = itemVal;
                    break;
                case "xhttp-host"_hash:
                    host = itemVal;
                    break;
                case "xhttp-mode"_hash:
                    mode = itemVal;
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    sni = itemVal;
                    break;
                case "alpn"_hash:
                    alpn_list = parseLoonAlpn(itemVal);
                    break;
                case "skip-cert-verify"_hash:
                case "skip-common-name-verify"_hash:
                    scv = itemVal;
                    break;
                case "server-cert-fingerprint-sha256"_hash:
                case "tls-cert-sha256"_hash:
                case "fingerprint"_hash:
                    fingerprint = itemVal;
                    break;
                case "tls-pubkey-sha256"_hash:
                    tls_pubkey_sha256 = itemVal;
                    break;
                case "server-cert-verify-name"_hash:
                    name_cert_verify = itemVal;
                    break;
                case "udp-relay"_hash:
                case "udp"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "tls13"_hash:
                    tls13 = itemVal;
                    break;
                case "underlying-proxy"_hash:
                    underlying_proxy = itemVal;
                    break;
                default:
                    if(applyXhttpExtraOption(itemName, itemVal, node, host))
                        break;
                    continue;
                }
            }
            // REALITY implies TLS
            if(!public_key.empty() && tls.empty())
                tls = "reality";
            if(!tls_pubkey_sha256.empty())
                node.TLSPubkeySha256 = tls_pubkey_sha256;

            vlessConstruct(node, VLESS_DEFAULT_GROUP, remarks, server, port, "", uuid, net, "", flow, mode, path, host, edge, tls, public_key, shortid, fingerprint, sni, alpn_list, "", encryption, udp, tfo, scv, tls13, underlying_proxy, v2ray_http_upgrade);
            if(!name_cert_verify.empty())
                node.NameCertVerify = name_cert_verify;
            if(!encoded_headers.empty())
                node.WsHeadersMap = encoded_headers;
            break;
        default:
            switch (hash_(remarks))
            {
            case "shadowsocks"_hash: // quantumult x style ss/ssr link
                server = trim(configs[0].substr(0, configs[0].rfind(":")));
                port = trim(configs[0].substr(configs[0].rfind(":") + 1));
                if(port == "0")
                    continue;
                for(i = 1; i < configs.size(); i++)
                {
                    vArray = splitKeyValue(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "method"_hash:
                        method = itemVal;
                        break;
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "ssr-protocol"_hash:
                        protocol = itemVal;
                        break;
                    case "ssr-protocol-param"_hash:
                        protoparam = itemVal;
                        break;
                    case "obfs"_hash:
                    {
                        switch(hash_(itemVal))
                        {
                        case "http"_hash:
                        case "tls"_hash:
                            plugin = "simple-obfs";
                            pluginopts_mode = itemVal;
                            break;
                        case "wss"_hash:
                            tls = "tls";
                            [[fallthrough]];
                        case "ws"_hash:
                            pluginopts_mode = "websocket";
                            plugin = "v2ray-plugin";
                            break;
                        default:
                            pluginopts_mode = itemVal;
                        }
                        break;
                    }
                    case "obfs-host"_hash:
                        pluginopts_host = itemVal;
                        break;
                    case "obfs-uri"_hash:
                        path = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls-cert-sha256"_hash:
                        fingerprint = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        mod_md5 = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_list = hexToAlpnList(itemVal);
                        break;
                    case "reality-base64-pubkey"_hash:
                        public_key = itemVal;
                        break;
                    case "reality-hex-shortid"_hash:
                        shortid = itemVal;
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                switch(hash_(plugin))
                {
                case "simple-obfs"_hash:
                    pluginopts = "obfs=" + pluginopts_mode;
                    if(!pluginopts_host.empty())
                        pluginopts += ";obfs-host=" + pluginopts_host;
                    break;
                case "v2ray-plugin"_hash:
                    if(pluginopts_host.empty() && !isIPv4(server) && !isIPv6(server))
                        pluginopts_host = server;
                    pluginopts = "mode=" + pluginopts_mode;
                    if(!pluginopts_host.empty())
                        pluginopts += ";host=" + pluginopts_host;
                    if(!path.empty())
                        pluginopts += ";path=" + path;
                    pluginopts += ";" + tls;
                    break;
                }
                if(!protocol.empty())
                {
                    ssrConstruct(node, SSR_DEFAULT_GROUP, remarks, server, port, protocol, method, pluginopts_mode, password, pluginopts_host, protoparam, udp, tfo, scv, underlying_proxy);
                }
                else
                {
                    ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts, udp, tfo, scv, tribool(), underlying_proxy);
                    if(!tls13.is_undef())
                        node.TLS13 = tls13;
                }
                if(!public_key.empty())
                    node.PublicKey = public_key;
                if(!shortid.empty())
                    node.ShortID = shortid;
                if(!fingerprint.empty())
                    node.Fingerprint = fingerprint;
                if(!mod_md5.empty())
                    node.TLSPubkeySha256 = mod_md5;
                if(!alpn_list.empty())
                    node.AlpnList = alpn_list;
                break;
            case "vmess"_hash: //quantumult x style vmess link
                server = trim(configs[0].substr(0, configs[0].rfind(":")));
                port = trim(configs[0].substr(configs[0].rfind(":") + 1));
                if(port == "0")
                    continue;
                net = "tcp";
                for(i = 1; i < configs.size(); i++)
                {
                    vArray = splitKeyValue(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "method"_hash:
                        method = itemVal;
                        break;
                    case "password"_hash:
                        id = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "obfs"_hash:
                        switch(hash_(itemVal))
                        {
                        case "ws"_hash:
                            net = "ws";
                            break;
                        case "http"_hash:
                        case "vmess-http"_hash:
                            net = "http";
                            break;
                        case "over-tls"_hash:
                            tls = "tls";
                            break;
                        case "wss"_hash:
                            net = "ws";
                            tls = "tls";
                            break;
                        }
                        break;
                    case "obfs-host"_hash:
                        host = itemVal;
                        break;
                    case "obfs-uri"_hash:
                        path = itemVal;
                        break;
                    case "over-tls"_hash:
                        tls = itemVal == "true" ? "tls" : "";
                        break;
                    case "tls-host"_hash:
                        host = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "aead"_hash:
                        aead = itemVal == "true" ? "0" : "1";
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    case "early-data-header-name"_hash:
                        node.WsEarlyDataHeaderName = itemVal;
                        break;
                    case "max-early-data"_hash:
                        node.WsMaxEarlyData = to_int(itemVal, 0);
                        break;
                    case "fingerprint"_hash:
                        fingerprint = itemVal;
                        break;
                    case "client-fingerprint"_hash:
                        fp = itemVal;
                        break;
                    case "reality-base64-pubkey"_hash:
                        public_key = itemVal;
                        break;
                    case "reality-hex-shortid"_hash:
                        shortid = itemVal;
                        break;
                    case "tls-cert-sha256"_hash:
                        mod_url = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        mod_md5 = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_list = hexToAlpnList(itemVal);
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                if(!public_key.empty())
                    node.PublicKey = public_key;
                if(!shortid.empty())
                    node.ShortID = shortid;
                if(!mod_md5.empty())
                    node.TLSPubkeySha256 = mod_md5;

                vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, server, port, "", id, aead, net, method, path, host, "", tls, "", alpn_list, udp, tfo, scv, tls13, underlying_proxy, mod_url.empty() ? fingerprint : mod_url, fp);
                break;
            case "trojan"_hash: //quantumult x style trojan link
                server = trim(configs[0].substr(0, configs[0].rfind(':')));
                port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                if(port == "0")
                    continue;
                for(i = 1; i < configs.size(); i++)
                {
                    vArray = splitKeyValue(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "over-tls"_hash:
                        tls = itemVal;
                        break;
                    case "tls-host"_hash:
                        host = itemVal;
                        sni = itemVal;
                        break;
                    case "obfs"_hash:
                        if(itemVal == "wss")
                            net = "ws";
                        break;
                    case "obfs-host"_hash:
                        host = itemVal;
                        sni = itemVal;
                        break;
                    case "obfs-uri"_hash:
                        path = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "fp"_hash:
                        fp = itemVal;
                        break;
                    case "reality-base64-pubkey"_hash:
                        public_key = itemVal;
                        break;
                    case "reality-hex-shortid"_hash:
                        shortid = itemVal;
                        break;
                    case "tls-cert-sha256"_hash:
                        mod_url = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        mod_md5 = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_list = hexToAlpnList(itemVal);
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                if(!public_key.empty())
                    node.PublicKey = public_key;
                if(!shortid.empty())
                    node.ShortID = shortid;
                if(!mod_url.empty())
                    node.Fingerprint = mod_url;
                if(!mod_md5.empty())
                    node.TLSPubkeySha256 = mod_md5;

                trojanConstruct(node, TROJAN_DEFAULT_GROUP, remarks, server, port, password, net, host, path, fp, sni, alpn_list, tls == "true" || net == "ws", udp, tfo, scv, tls13, underlying_proxy);
                break;
            case "http"_hash: //quantumult x style http links
                server = trim(configs[0].substr(0, configs[0].rfind(':')));
                port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                if(port == "0")
                    continue;
                for(i = 1; i < configs.size(); i++)
                {
                    vArray = splitKeyValue(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "username"_hash:
                        username = itemVal;
                        break;
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "over-tls"_hash:
                        tls = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls-host"_hash:
                        sni = itemVal;
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "reality-base64-pubkey"_hash:
                        public_key = itemVal;
                        break;
                    case "reality-hex-shortid"_hash:
                        shortid = itemVal;
                        break;
                    case "tls-cert-sha256"_hash:
                        mod_url = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        mod_md5 = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_list = hexToAlpnList(itemVal);
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                if(username == "none")
                    username.clear();
                if(password == "none")
                    password.clear();
                if(!public_key.empty())
                    node.PublicKey = public_key;
                if(!shortid.empty())
                    node.ShortID = shortid;
                if(!mod_url.empty())
                    node.Fingerprint = mod_url;
                if(!mod_md5.empty())
                    node.TLSPubkeySha256 = mod_md5;
                if(!alpn_list.empty())
                    node.AlpnList = alpn_list;

                httpConstruct(node, HTTP_DEFAULT_GROUP, remarks, server, port, username, password, tls == "true", tfo, scv, tls13, underlying_proxy, "", "", "", "", sni, udp);
                break;
            case "socks5"_hash: //quantumult x style socks5 links
                server = trim(configs[0].substr(0, configs[0].rfind(':')));
                port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                if(port == "0")
                    continue;
                for(i = 1; i < configs.size(); i++)
                {
                    vArray = splitKeyValue(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "username"_hash:
                        username = itemVal;
                        break;
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "over-tls"_hash:
                        tls = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls-host"_hash:
                        sni = itemVal;
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "reality-base64-pubkey"_hash:
                        public_key = itemVal;
                        break;
                    case "reality-hex-shortid"_hash:
                        shortid = itemVal;
                        break;
                    case "tls-cert-sha256"_hash:
                        mod_url = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        mod_md5 = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_list = hexToAlpnList(itemVal);
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                if(username == "none")
                    username.clear();
                if(password == "none")
                    password.clear();
                if(!public_key.empty())
                    node.PublicKey = public_key;
                if(!shortid.empty())
                    node.ShortID = shortid;
                if(!mod_url.empty())
                    node.Fingerprint = mod_url;
                if(!mod_md5.empty())
                    node.TLSPubkeySha256 = mod_md5;
                if(!alpn_list.empty())
                    node.AlpnList = alpn_list;

                socksConstruct(node, SOCKS_DEFAULT_GROUP, remarks, server, port, username, password, udp, tfo, scv, underlying_proxy, "", tls == "true", "", "", "", sni);
                break;
            case "vless"_hash: // quantumult x style vless link
                server = trim(configs[0].substr(0, configs[0].rfind(":")));
                port = trim(configs[0].substr(configs[0].rfind(":") + 1));
                if(port == "0")
                    continue;
                net = "tcp";
                for(i = 1; i < configs.size(); i++)
                {
                    vArray = split(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "method"_hash:
                        method = itemVal;
                        break;
                    case "password"_hash:
                        id = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "obfs"_hash:
                        switch(hash_(itemVal))
                        {
                            case "ws"_hash:
                                net = "ws";
                                break;
                            case "http"_hash:
                                net = "http";
                                break;
                            case "over-tls"_hash:
                                tls = "tls";
                                break;
                            case "wss"_hash:
                                net = "ws";
                                tls = "tls";
                                break;
                        }
                        break;
                    case "obfs-host"_hash:
                        host = itemVal;
                        break;
                    case "obfs-uri"_hash:
                        path = itemVal;
                        break;
                    case "tls-host"_hash:
                        host = itemVal;
                        sni = itemVal;
                        break;
                    case "over-tls"_hash:
                        tls = itemVal == "true" ? "tls" : "";
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "reality-base64-pubkey"_hash:
                        public_key = itemVal;
                        break;
                    case "reality-hex-shortid"_hash:
                        shortid = itemVal;
                        break;
                    case "vless-flow"_hash:
                        flow = itemVal;
                        break;
                    case "fingerprint"_hash:
                        fingerprint = itemVal;
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    case "aead"_hash:
                        aead = itemVal == "true" ? "0" : "1";
                        break;
                    case "tls-cert-sha256"_hash:
                        mod_url = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        mod_md5 = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_list = hexToAlpnList(itemVal);
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                if(!mod_md5.empty())
                    node.TLSPubkeySha256 = mod_md5;

                vlessConstruct(node, VLESS_DEFAULT_GROUP, remarks, server, port, type, id, net, "", flow, "", path, host, "", tls, public_key, shortid, mod_url.empty() ? fingerprint : mod_url, sni, alpn_list, "", "", udp, tfo, scv, tls13, underlying_proxy, tribool(), tribool(), tribool(), tribool(), "", "", "");
                break;
            case "hysteria2"_hash:
                server = trim(configs[0].substr(0, configs[0].rfind(':')));
                port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                if(port == "0")
                    continue;
                for(i = 1; i < configs.size(); i++)
                {
                    vArray = splitKeyValue(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "up"_hash:
                    case "upload-bandwidth"_hash:
                        up = itemVal;
                        break;
                    case "down"_hash:
                    case "download-bandwidth"_hash:
                        down = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "sni"_hash:
                    case "tls-host"_hash:
                        sni = itemVal;
                        break;
                    case "server-cert-fingerprint-sha256"_hash:
                    case "fingerprint"_hash:
                    case "tls-cert-sha256"_hash:
                        fingerprint = itemVal;
                        break;
                    case "port-hopping"_hash:
                        ports = trimQuote(itemVal);
                        break;
                    case "port-hopping-interval"_hash:
                        hop_interval = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "obfs"_hash:
                        plugin = itemVal;
                        break;
                    case "obfs-password"_hash:
                        pluginopts = itemVal;
                        break;
                    case "salamander-password"_hash:
                        plugin = "salamander";
                        pluginopts = itemVal;
                        break;
                    case "gecko-password"_hash:
                        mod_url = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        mod_md5 = itemVal;
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                if(!mod_url.empty())
                    node.GeckoPassword = mod_url;
                if(!mod_md5.empty())
                    node.TLSPubkeySha256 = mod_md5;

                hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, remarks, server, port, ports, up, down, password, "", plugin, pluginopts, sni, fingerprint, "", "", "", hop_interval, "", "", "", "", "", "", udp, tfo, scv, underlying_proxy);
                break;
            case "anytls"_hash:
                server = trim(configs[0].substr(0, configs[0].rfind(':')));
                port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                if(port == "0")
                    continue;
                for(i = 1; i < configs.size(); i++)
                {
                    vArray = splitKeyValue(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "tls-host"_hash:
                        sni = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    case "reuse"_hash:
                        reuse = itemVal;
                        break;
                    case "reality-base64-pubkey"_hash:
                        public_key = itemVal;
                        break;
                    case "reality-hex-shortid"_hash:
                        shortid = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "tls-cert-sha256"_hash:
                        mod_url = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        mod_md5 = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_list = hexToAlpnList(itemVal);
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                if(!public_key.empty())
                    node.PublicKey = public_key;
                if(!shortid.empty())
                    node.ShortID = shortid;
                if(!mod_md5.empty())
                    node.TLSPubkeySha256 = mod_md5;

                anyTLSConstruct(node, ANYTLS_DEFAULT_GROUP, remarks, server, port, password, sni, alpn_list, mod_url, "", "", "", tfo, scv, tls13, underlying_proxy, "", "", reuse, udp);
                break;
            case "mieru"_hash: // quantumult x style mieru link
                server = trim(configs[0].substr(0, configs[0].rfind(':')));
                port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                if(port == "0")
                    continue;
                for(i = 1; i < configs.size(); i++)
                {
                    vArray = splitKeyValue(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "username"_hash:
                        username = itemVal;
                        break;
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "over-tls"_hash:
                        if(itemVal == "true")
                            tls = "tls";
                        break;
                    case "tls-host"_hash:
                        sni = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "reality-base64-pubkey"_hash:
                        public_key = itemVal;
                        break;
                    case "reality-hex-shortid"_hash:
                        shortid = itemVal;
                        break;
                    case "tls-cert-sha256"_hash:
                        fingerprint = itemVal;
                        break;
                    case "tls-pubkey-sha256"_hash:
                        mod_md5 = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_list = hexToAlpnList(itemVal);
                        break;
                    case "underlying-proxy"_hash:
                        underlying_proxy = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                mieruConstruct(node, MIERU_DEFAULT_GROUP, remarks, port, password, server, "", username, "", "", udp, tfo, scv, tls13, underlying_proxy, "", "", "");
                if(tls.empty() && !public_key.empty())
                    tls = "reality";
                if(tls == "tls" || tls == "reality")
                    node.TLSSecure = true;
                if(!sni.empty())
                    node.SNI = sni;
                if(!public_key.empty())
                    node.PublicKey = public_key;
                if(!shortid.empty())
                    node.ShortID = shortid;
                if(!fingerprint.empty())
                    node.Fingerprint = fingerprint;
                if(!mod_md5.empty())
                    node.TLSPubkeySha256 = mod_md5;
                if(!alpn_list.empty())
                    node.AlpnList = alpn_list;
                break;
            default:
                continue;
            }
            break;
        }

        applyLoonExtraOptions(node, configs);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
    return index > original_size;
}

void explodeSSTap(std::string sstap, std::vector<Proxy> &nodes)
{
    std::string configType, group, remarks, server, port;
    std::string cipher;
    std::string user, pass;
    std::string protocol, protoparam, obfs, obfsparam;
    Document json;
    uint32_t index = nodes.size();
    json.Parse(sstap.data());
    if(json.HasParseError() || !json.IsObject())
        return;

    for(uint32_t i = 0; i < json["configs"].Size(); i++)
    {
        Proxy node;
        json["configs"][i]["group"] >> group;
        json["configs"][i]["remarks"] >> remarks;
        json["configs"][i]["server"] >> server;
        port = GetMember(json["configs"][i], "server_port");
        if(port == "0")
            continue;

        if(remarks.empty())
            remarks = server + ":" + port;

        json["configs"][i]["password"] >> pass;
        json["configs"][i]["type"] >> configType;
        switch(to_int(configType, 0))
        {
        case 5: //socks 5
            json["configs"][i]["username"] >> user;
            socksConstruct(node, group, remarks, server, port, user, pass);
            break;
        case 6: //ss/ssr
            json["configs"][i]["protocol"] >> protocol;
            json["configs"][i]["obfs"] >> obfs;
            json["configs"][i]["method"] >> cipher;
            if(find(ss_ciphers.begin(), ss_ciphers.end(), cipher) != ss_ciphers.end() && protocol == "origin" && obfs == "plain") //is ss
            {
                ssConstruct(node, group, remarks, server, port, pass, cipher, "", "");
            }
            else //is ssr cipher
            {
                json["configs"][i]["obfsparam"] >> obfsparam;
                json["configs"][i]["protocolparam"] >> protoparam;
                ssrConstruct(node, group, remarks, server, port, protocol, cipher, obfs, pass, obfsparam, protoparam);
            }
            break;
        default:
            continue;
        }

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeNetchConf(std::string netch, std::vector<Proxy> &nodes)
{
    Document json;
    uint32_t index = nodes.size();

    json.Parse(netch.data());
    if(json.HasParseError() || !json.IsObject())
        return;

    if(!json.HasMember("Server"))
        return;

    for(uint32_t i = 0; i < json["Server"].Size(); i++)
    {
        Proxy node;
        explodeNetch("Netch://" + base64Encode(json["Server"][i] | SerializeObject()), node);

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

int explodeConfContent(const std::string &content, std::vector<Proxy> &nodes)
{
    ConfType filetype = ConfType::Unknow;

    // sing-box configs may contain keys that collide with other conf formats (e.g. snell's "version" looks like SS conf), check before the sniffing chain
    if(strFind(content, "\"inbounds\"") && strFind(content, "\"outbounds\"") && strFind(content, "\"route\""))
    {
        explodeSub(content, nodes);
        return !nodes.empty();
    }

    if(strFind(content, "\"version\""))
        filetype = ConfType::SS;
    else if(strFind(content, "\"serverSubscribes\""))
        filetype = ConfType::SSR;
    else if(strFind(content, "\"uiItem\"") || strFind(content, "vnext"))
        filetype = ConfType::V2Ray;
    else if(strFind(content, "\"proxy_apps\""))
        filetype = ConfType::SSConf;
    else if(strFind(content, "\"idInUse\""))
        filetype = ConfType::SSTap;
    else if(strFind(content, "\"local_address\"") && strFind(content, "\"local_port\""))
        filetype = ConfType::SSR; //use ssr config parser
    else if(strFind(content, "\"ModeFileNameType\""))
        filetype = ConfType::Netch;

    switch(filetype)
    {
    case ConfType::SS:
        explodeSSConf(content, nodes);
        break;
    case ConfType::SSR:
        explodeSSRConf(content, nodes);
        break;
    case ConfType::V2Ray:
        explodeVmessConf(content, nodes);
        break;
    case ConfType::SSConf:
        explodeSSAndroid(content, nodes);
        break;
    case ConfType::SSTap:
        explodeSSTap(content, nodes);
        break;
    case ConfType::Netch:
        explodeNetchConf(content, nodes);
        break;
    default:
        //try to parse as a local subscription
        explodeSub(content, nodes);
    }

    return !nodes.empty();
}

void explodeSingboxTransport(rapidjson::Value &singboxNode, std::string &net, std::string &host, std::string &path, std::string edge)
{
    if(singboxNode.HasMember("transport") && singboxNode["transport"].IsObject())
    {
        rapidjson::Value &transport = singboxNode["transport"];
        net = GetMember(transport, "type");
        switch(hash_(net))
        {
            case "http"_hash:
            {
                host = GetMember(transport, "host");
                break;
            }
            case "ws"_hash:
            {
                path = GetMember(transport, "path");
                if(transport.HasMember("headers") && transport["headers"].IsObject())
                {
                    rapidjson::Value &headers = transport["headers"];
                    host = GetMember(headers, "Host");
                    edge = GetMember(headers, "Edge");
                }
                break;
            }
            case "grpc"_hash:
            {
                path = GetMember(transport, "service_name");
                break;
            }
            default:
                net = "tcp";
                path.clear();
                break;
        }
    }
    else
    {
        net = "tcp";
        host.clear();
        edge.clear();
        path.clear();
    }
}

void explodeSingbox(rapidjson::Value &outbounds, std::vector<Proxy> &nodes)
{
    uint32_t index = nodes.size();
    for(rapidjson::SizeType i = 0; i < outbounds.Size(); ++i)
    {
        if(outbounds[i].IsObject())
        {
            std::string proxytype, ps, server, port, cipher, group, password, underlying_proxy; //common
            std::string type = "none", id, aid = "0", net = "tcp", path, host, edge, tls, sni; //vmess
            std::string plugin, pluginopts, pluginopts_mode, pluginopts_host, pluginopts_mux, pluginopts_version, pluginopts_password; //ss
            std::string protocol, protoparam, obfs, obfsparam; //ssr
            std::string flow, mode; //trojan
            std::string user; //socks
            std::string ip, ipv6, private_key, public_key, mtu; //wireguard
            std::string ports, obfs_protocol, up, up_speed, down, down_speed, auth, auth_str,/* obfs, sni,*/ fingerprint, ca, ca_str, recv_window_conn, recv_window, disable_mtu_discovery, hop_interval, alpn; //hysteria
            std::vector<std::string> hysteria_alpnList;
            std::string obfs_password, cwnd; //hysteria2
            std::string token, uuid,/*ip , password*/ heartbeat_interval, disable_sni, reduce_rtt, request_timeout, udp_relay_mode, congestion_controller, max_udp_relay_packet_size, max_open_streams, fast_open, tuic_version;   //tuic
            std::string short_id, packet_encoding, encryption, spider_x; // vless
            std::string idle_session_check_interval, idle_session_timeout, min_idle_session; // anyTLS
            tribool reuse = tribool();
            string_array dns_server;
            tribool udp = tribool(), tfo = tribool(), scv = tribool(), disablesni = tribool();
            rapidjson::Value &singboxNode = outbounds[i];
            if(singboxNode.HasMember("type") && singboxNode["type"].IsString())
            {
                Proxy node;
                proxytype = singboxNode["type"].GetString();
                ps = GetMember(singboxNode, "tag");
                server = GetMember(singboxNode, "server");
                port = GetMember(singboxNode, "server_port");
                tfo = GetMember(singboxNode, "tcp_fast_open");
                std::vector<std::string> alpnList;
                if(singboxNode.HasMember("tls") && singboxNode["tls"].IsObject())
                {
                    rapidjson::Value &tlsObj = singboxNode["tls"];
                    if(tlsObj.HasMember("enabled") && tlsObj["enabled"].IsBool() && tlsObj["enabled"].GetBool())
                        tls = "tls";
                    sni = GetMember(tlsObj, "server_name");
                    if(tlsObj.HasMember("alpn") && tlsObj["alpn"].IsArray() && !tlsObj["alpn"].Empty())
                    {
                        auto &alpns = tlsObj["alpn"];
                        if(alpns.Size() > 0)
                        {
                            alpn = alpns[0].GetString();
                            for(auto &item: tlsObj["alpn"].GetArray())
                            {
                                if(item.IsString())
                                    alpnList.emplace_back(item.GetString());
                            }
                        }
                    }
                    if(tlsObj.HasMember("insecure") && tlsObj["insecure"].IsBool())
                        scv = tlsObj["insecure"].GetBool();
                    if(tlsObj.HasMember("disable_sni") && tlsObj["disable_sni"].IsBool())
                        disablesni = tlsObj["disable_sni"].GetBool();
                    if(tlsObj.HasMember("certificate") && tlsObj["certificate"].IsString())
                        ca_str = tlsObj["certificate"].GetString();
                    if(tlsObj.HasMember("ech") && tlsObj["ech"].IsObject())
                    {
                        rapidjson::Value &ech = tlsObj["ech"];
                        if(ech.HasMember("enabled") && ech["enabled"].IsBool())
                            node.EchEnable = ech["enabled"].GetBool();
                        if(ech.HasMember("query_server_name") && ech["query_server_name"].IsString())
                            node.EchQueryServerName = ech["query_server_name"].GetString();
                        if(ech.HasMember("config"))
                        {
                            std::string pem;
                            if(ech["config"].IsString())
                                pem = ech["config"].GetString();
                            else if(ech["config"].IsArray() && !ech["config"].Empty() && ech["config"][0].IsString())
                                pem = ech["config"][0].GetString();
                            if(!pem.empty())
                            {
                                // sing-box stores ECHConfigList as a PEM block; mihomo uses base64.
                                std::string body;
                                for(const std::string &line : split(pem, "\n"))
                                {
                                    std::string item = trim(line);
                                    if(item.empty() || startsWith(item, "-----"))
                                        continue;
                                    body += item;
                                }
                                std::string raw = base64Decode(body);
                                if(!raw.empty())
                                    node.EchConfig = base64Encode(raw);
                            }
                        }
                    }
                    if(tlsObj.HasMember("reality") && tlsObj["reality"].IsObject())
                    {
                        tls = "reality";
                        rapidjson::Value &reality = tlsObj["reality"];
                        if(reality.HasMember("server_name") && reality["server_name"].IsString())
                            host = reality["server_name"].GetString();
                        if(reality.HasMember("public_key") && reality["public_key"].IsString())
                            public_key = reality["public_key"].GetString();
                        if(reality.HasMember("short_id") && reality["short_id"].IsString())
                            short_id = reality["short_id"].GetString();
                    }
                }
                else
                    tls = "false";
                switch(hash_(proxytype))
                {
                    case "vmess"_hash:
                        group = V2RAY_DEFAULT_GROUP;
                        id = GetMember(singboxNode, "uuid");
                        if(id.length() < 36)
                        {
                            break;
                        }
                        aid = GetMember(singboxNode, "alter_id");
                        cipher = GetMember(singboxNode, "security");
                        explodeSingboxTransport(singboxNode, net, host, path, edge);
                        vmessConstruct(node, group, ps, server, port, "", id, aid, net, cipher, path, host, edge, tls, sni, alpnList, udp, tfo, scv, tribool(), underlying_proxy, "", "", tribool(), tribool());
                        break;
                    case "shadowsocks"_hash:
                        group = SS_DEFAULT_GROUP;
                        cipher = GetMember(singboxNode, "method");
                        password = GetMember(singboxNode, "password");
                        plugin = GetMember(singboxNode, "plugin");
                        pluginopts = GetMember(singboxNode, "plugin_opts");
                        ssConstruct(node, group, ps, server, port, password, cipher, plugin, pluginopts, udp, tfo, scv,  tribool(), underlying_proxy);
                        break;
                    case "http"_hash:
                        group = HTTP_DEFAULT_GROUP;
                        password = GetMember(singboxNode, "password");
                        user = GetMember(singboxNode, "username");
                        httpConstruct(node, group, ps, server, port, user, password, tls == "tls", tfo, scv);
                        break;
                    case "socks"_hash:
                        group = SOCKS_DEFAULT_GROUP;
                        user = GetMember(singboxNode, "username");
                        password = GetMember(singboxNode, "password");
                        socksConstruct(node, group, ps, server, port, user, password);
                        break;
                    case "trojan"_hash:
                        group = TROJAN_DEFAULT_GROUP;
                        password = GetMember(singboxNode, "password");
                        explodeSingboxTransport(singboxNode, net, host, path, edge);
                        trojanConstruct(node, group, ps, server, port, password, net, host, path, "", sni, alpnList, true, udp, tfo, scv, tribool(), underlying_proxy);
                        break;
                    case "wireguard"_hash:
                        group = WG_DEFAULT_GROUP;
                        ip = GetMember(singboxNode, "inet4_bind_address");
                        ipv6 = GetMember(singboxNode, "inet6_bind_address");
                        public_key = GetMember(singboxNode, "public_key");
                        private_key = GetMember(singboxNode, "private_key");
                        mtu = GetMember(singboxNode, "mtu");
                        password = GetMember(singboxNode, "pre_shared_key");
                        dns_server = {"dns"};
                        wireguardConstruct(node, group, ps, server, port, ip, ipv6, private_key, public_key, password, dns_server, mtu, "0", "", "", udp, underlying_proxy);
                        break;
                    case "hysteria"_hash:
                        group = HYSTERIA_DEFAULT_GROUP;
                        protocol = GetMember(singboxNode, "protocol");
                        up_speed = GetMember(singboxNode, "up_mbps");
                        if(up_speed.empty()) up = GetMember(singboxNode, "up");
                        down_speed = GetMember(singboxNode, "down_mbps");
                        if(down_speed.empty()) down = GetMember(singboxNode, "down");
                        auth = GetMember(singboxNode, "auth");
                        if(singboxNode.HasMember("auth_str") && singboxNode["auth_str"].IsString())
                            auth_str = GetMember(singboxNode, "auth_str");
                        obfs = GetMember(singboxNode, "obfs");
                        sni = GetMember(singboxNode, "sni");
                        fingerprint = GetMember(singboxNode, "fingerprint");
                        alpn = GetMember(singboxNode, "alpn");
                        ca = GetMember(singboxNode, "ca");
                        ca_str = GetMember(singboxNode, "ca_str");
                        recv_window_conn = GetMember(singboxNode, "recv_window_conn");
                        recv_window = GetMember(singboxNode, "recv_window");
                        disable_mtu_discovery = GetMember(singboxNode, "disable_mtu_discovery");
                        hysteriaConstruct(node, group, ps, server, port, "", protocol, obfs_protocol, up, up_speed, down, down_speed, auth, auth_str, obfs, sni, fingerprint, ca, ca_str, recv_window_conn, recv_window, disable_mtu_discovery, "", hysteria_alpnList, alpn, tfo, scv, underlying_proxy);
                        break;
                    case "hysteria2"_hash:
                        group = HYSTERIA2_DEFAULT_GROUP;
                        ports = GetMember(singboxNode, "ports");
                        up_speed = GetMember(singboxNode, "up_mbps");
                        down_speed = GetMember(singboxNode, "down_mbps");
                        password = GetMember(singboxNode, "password");
                        if(singboxNode.HasMember("obfs") && singboxNode["obfs"].IsObject())
                        {
                            rapidjson::Value &obfsOpt = singboxNode["obfs"];
                            obfs = GetMember(obfsOpt, "obfs");
                            obfs_password = GetMember(obfsOpt, "password");
                        }
                        sni = GetMember(singboxNode, "sni");
                        fingerprint = GetMember(singboxNode, "fingerprint");
                        alpn =GetMember(singboxNode, "alpn");
                        ca = GetMember(singboxNode, "ca");
                        ca_str = GetMember(singboxNode, "ca_str");
                        cwnd = GetMember(singboxNode, "cwnd");
                        hop_interval = GetMember(singboxNode, "hop_interval");

                        hysteria2Construct(node, group, ps, server, port, ports, up_speed, down_speed, password, "", obfs, obfs_password, sni, fingerprint, ca, ca_str, cwnd, hop_interval, "", "", "", "", "", "", tribool(), tfo, scv, underlying_proxy);
                        break;
                    case "vless"_hash:
                        group = VLESS_DEFAULT_GROUP;
                        id = GetMember(singboxNode, "uuid");
                        flow = GetMember(singboxNode, "flow");
                        encryption = GetMember(singboxNode, "encryption");
                        packet_encoding = GetMember(singboxNode, "packet_encoding");
                        if(singboxNode.HasMember("transport") && singboxNode["transport"].IsObject())
                        {
                            rapidjson::Value &transport = singboxNode["transport"];
                            net = GetMember(transport, "type");
                            switch(hash_(net))
                            {
                                case "tcp"_hash:
                                {
                                    break;
                                }
                                case "ws"_hash:
                                {
                                    path = GetMember(transport, "path");
                                    if(transport.HasMember("headers") && transport["headers"].IsObject())
                                    {
                                        rapidjson::Value &headers = transport["headers"];
                                        host = GetMember(headers, "Host");
                                        edge = GetMember(headers, "Edge");
                                    }
                                    break;
                                }
                                case "http"_hash:
                                {
                                    host = GetMember(transport, "host");
                                    path = GetMember(transport, "path");
                                    edge.clear();
                                    break;
                                }
                                case "httpupgrade"_hash:
                                {
                                    net = "h2";
                                    host = GetMember(transport, "host");
                                    path = GetMember(transport, "path");
                                    edge.clear();
                                    break;
                                }
                                case "grpc"_hash:
                                {
                                    host = server;
                                    path = GetMember(transport, "service_name");
                                    break;
                                }
                            }
                        }
                        vlessConstruct(node, group, ps, server, port, type, id, net, "", flow, mode, path, host, "", tls, public_key, short_id, fingerprint, sni, alpnList, packet_encoding, encryption, udp, tfo, scv, tribool(), underlying_proxy, tribool(), tribool(), tribool(), tribool(), "", "", spider_x);
                        break;
                    case "tuic"_hash:
                        group = TUIC_DEFAULT_GROUP;
                        token = GetMember(singboxNode, "token");
                        uuid = GetMember(singboxNode, "uuid");
                        password = GetMember(singboxNode, "password");
                        congestion_controller = GetMember(singboxNode, "congestion_control");
                        udp_relay_mode = GetMember(singboxNode, "udp_relay_mode");
                        if(singboxNode.HasMember("zero_rtt_handshake") && singboxNode["zero_rtt_handshake"].IsBool())
                            reduce_rtt = singboxNode["zero_rtt_handshake"].GetBool();
                        heartbeat_interval = GetMember(singboxNode, "heartbeat");
                        fast_open = GetMember(singboxNode, "fast_open");
                        sni = GetMember(singboxNode, "sni");
                        alpn = GetMember(singboxNode, "alpn");
                        TUICConstruct(node, group, ps, server, port, uuid, password, ip, heartbeat_interval, alpn, disable_sni, reduce_rtt, request_timeout, udp_relay_mode, congestion_controller, max_udp_relay_packet_size, max_open_streams, sni, fast_open, token, tuic_version, tfo, scv, underlying_proxy, tribool(), 0);
                        break;
                    case "anytls"_hash:
                        group = ANYTLS_DEFAULT_GROUP;
                        password = GetMember(singboxNode, "password");
                        if(singboxNode.HasMember("reuse") && singboxNode["reuse"].IsBool())
                            reuse = singboxNode["reuse"].GetBool();
                        anyTLSConstruct(node, ANYTLS_DEFAULT_GROUP, ps, server, port, password, sni, alpnList, fingerprint, idle_session_check_interval, idle_session_timeout, min_idle_session, tfo, scv, tribool(), underlying_proxy, "", "", reuse);
                        break;
                    case "naive"_hash:
                    {
                        group = NAIVE_DEFAULT_GROUP;
                        user = GetMember(singboxNode, "username");
                        password = GetMember(singboxNode, "password");
                        std::string protocol = "https";
                        if(singboxNode.HasMember("quic") && singboxNode["quic"].IsBool())
                        {
                            if(singboxNode["quic"].GetBool())
                                protocol = "quic";
                        }
                        int insecure_concurrency = 0;
                        if(singboxNode.HasMember("insecure_concurrency") && singboxNode["insecure_concurrency"].IsInt())
                            insecure_concurrency = singboxNode["insecure_concurrency"].GetInt();
                        std::string extra_headers;
                        if(singboxNode.HasMember("extra_headers") && singboxNode["extra_headers"].IsObject())
                        {
                            for(const auto &header : singboxNode["extra_headers"].GetObject())
                            {
                                if(!header.name.IsString() || !header.value.IsString())
                                    continue;
                                if(!extra_headers.empty())
                                    extra_headers += "\r\n";
                                extra_headers += std::string(header.name.GetString()) + ": " + header.value.GetString();
                            }
                        }
                        tribool udp_over_tcp;
                        int udp_over_tcp_version = 0;
                        if(singboxNode.HasMember("udp_over_tcp"))
                        {
                            const rapidjson::Value &uot = singboxNode["udp_over_tcp"];
                            if(uot.IsBool())
                                udp_over_tcp = uot.GetBool();
                            else if(uot.IsObject())
                            {
                                if(uot.HasMember("enabled") && uot["enabled"].IsBool())
                                    udp_over_tcp = uot["enabled"].GetBool();
                                if(uot.HasMember("version") && uot["version"].IsInt())
                                    udp_over_tcp_version = uot["version"].GetInt();
                            }
                        }
                        naiveConstruct(node, group, ps, server, port, user, password, sni, protocol, insecure_concurrency, extra_headers, 0, 0, tribool(), tfo, scv, underlying_proxy);
                        if(!ca_str.empty())
                            node.Ca = ca_str;
                        if(!udp_over_tcp.is_undef())
                            node.UDPoverTCP = udp_over_tcp;
                        if(udp_over_tcp_version > 0)
                            node.UDPOverTCPVersion = udp_over_tcp_version;
                        break;
                    }
                    case "ssh"_hash:
                    {
                        group = SSH_DEFAULT_GROUP;
                        node.Type = ProxyType::SSH;
                        node.Group = group;
                        node.Remark = ps;
                        node.Hostname = server;
                        node.Port = to_int(port);
                        node.UnderlyingProxy = underlying_proxy;
                        node.Username = GetMember(singboxNode, "user");
                        node.Password = GetMember(singboxNode, "password");
                        node.SSHPrivateKey = GetMember(singboxNode, "private_key");
                        node.SSHPrivateKeyPassphrase = GetMember(singboxNode, "private_key_passphrase");
                        if(singboxNode.HasMember("host_key") && singboxNode["host_key"].IsArray())
                        {
                            for(const auto &v : singboxNode["host_key"].GetArray())
                                if(v.IsString())
                                    node.SSHHostKey.emplace_back(v.GetString());
                        }
                        if(singboxNode.HasMember("host_key_algorithms") && singboxNode["host_key_algorithms"].IsArray())
                        {
                            for(const auto &v : singboxNode["host_key_algorithms"].GetArray())
                                if(v.IsString())
                                    node.SSHHostKeyAlgorithms.emplace_back(v.GetString());
                        }
                        if(!tfo.is_undef())
                            node.TCPFastOpen = tfo;
                        break;
                    }
                    case "snell"_hash:
                    {
                        group = SNELL_DEFAULT_GROUP;
                        password = GetMember(singboxNode, "psk");
                        if(password.empty())
                            password = GetMember(singboxNode, "password");
                        obfs = GetMember(singboxNode, "obfs_mode");
                        if(obfs == "none")
                            obfs.clear();
                        if(!obfs.empty())
                            host = GetMember(singboxNode, "obfs_host");
                        // sing-box network defaults to both; only "tcp" disables UDP
                        std::string snell_network = GetMember(singboxNode, "network");
                        snellConstruct(node, group, ps, server, port, password, obfs, host, (uint16_t)to_int(GetMember(singboxNode, "version")), tribool(snell_network != "tcp"), tfo, scv, underlying_proxy);
                        if(singboxNode.HasMember("reuse") && singboxNode["reuse"].IsBool())
                            node.Reuse = singboxNode["reuse"].GetBool();
                        node.SnellUserKey = GetMember(singboxNode, "userkey");
                        node.SnellMode = GetMember(singboxNode, "mode");
                        break;
                    }
                    default:
                        continue;
                }
                node.Id = index;
                nodes.emplace_back(std::move(node));
                index++;
            }
        }
    }
}

void explode(const std::string &link, Proxy &node)
{
    if(startsWith(link, "ssr://"))
        explodeSSR(link, node);
    else if(startsWith(link, "vmess://") || startsWith(link, "vmess1://"))
        explodeVmess(link, node);
    else if(startsWith(link, "ss://"))
        explodeSS(link, node);
    else if(startsWith(link, "socks://") || startsWith(link, "https://t.me/socks") || startsWith(link, "tg://socks"))
        explodeSocks(link, node);
    else if(startsWith(link, "https://t.me/http") || startsWith(link, "tg://http")) //telegram style http link
        explodeHTTP(link, node);
    else if(startsWith(link, "Netch://"))
        explodeNetch(link, node);
    else if(startsWith(link, "trojan://") || startsWith(link, "trojan-go://"))
        explodeTrojan(link, node);
    else if(startsWith(link, "hysteria2://") || startsWith(link, "hy2://"))
        explodeHysteria2(link, node);
    else if(startsWith(link, "anytls://"))
        explodeAnyTLS(link, node);
    else if(startsWith(link, "hysteria://"))
        explodeHysteria(link, node);
    else if(startsWith(link, "masque://"))
        explodeMasque(link, node);
    else if(startsWith(link, "tuic://"))
        explodeTUIC(link, node);
    else if(startsWith(link, "vless://") || startsWith(link, "vless1://"))
        explodeVLESS(link, node);
    else if(startsWith(link, "sudoku://") || startsWith(link, "sudoku1://"))
        explodeSudoku(link, node);
    else if(startsWith(link, "mierus://") || startsWith(link, "mieru://"))
        explodeMierus(link, node);
    else if(startsWith(link, "wireguard://") || startsWith(link, "wg://"))
        explodeWireguard(link, node);
    else if(startsWith(link, "trusttunnel://") || startsWith(link, "tt://?"))
        explodeTrustTunnel(link, node);
    else if(startsWith(link, "openvpn://"))
        explodeOpenVPN(link, node);
    else if(startsWith(link, "naive+https://") || startsWith(link, "naive+http://") || startsWith(link, "naive+quic://"))
        explodeNaive(link, node);
    else if(startsWith(link, "tsubasa://"))
        explodeTsubasa(link, node);
    else if(isLink(link))
        explodeHTTPSub(link, node);
}

void explodeSub(std::string sub, std::vector<Proxy> &nodes)
{
    std::stringstream strstream;
    std::string strLink;
    bool processed = false;

    //try to parse as SSD configuration
    if(startsWith(sub, "ssd://"))
    {
        explodeSSD(sub, nodes);
        processed = true;
    }

    //try to parse as clash configuration
    try
    {
        if(!processed && regFind(sub, "\"?(Proxy|proxies)\"?:"))
        {
            std::string cleaned_yaml;
            std::istringstream iss(sub);
            std::string line;
            bool in_proxies_array = false;
            while(std::getline(iss, line))
            {
                if(regFind(line, "^(?:Proxy|proxies):"))
                {
                    in_proxies_array = true;
                    cleaned_yaml += line + "\n";
                    continue;
                }
                if(in_proxies_array && !line.empty() && line[0] != ' ' && line[0] != '#' && line[0] != '\t')
                {
                    in_proxies_array = false;
                    cleaned_yaml += line + "\n";
                    continue;
                }
                if(in_proxies_array)
                {
                    std::string trimmed = trim(line);
                    if(trimmed.empty())
                        continue;
                    if(trimmed[0] == '#')
                    {
                        if(global.printDbgInfo)
                        {
                            writeLog(LOG_TYPE_RENDER, "Skipping comment line in proxies array: " + (trimmed.length() > 60 ? trimmed.substr(0, 60) + "..." : trimmed), LOG_LEVEL_DEBUG);
                        }
                        continue;
                    }
                    cleaned_yaml += line + "\n";
                    continue;
                }
                cleaned_yaml += line + "\n";
            }
            regGetMatch(cleaned_yaml, R"(^(?:Proxy|proxies):$\s(?:(?:^ +?.*$| *?-.*$|)\s?)+)", 1, &sub);
            Node yamlnode = Load(sub);
            if(yamlnode.size() && (yamlnode["Proxy"].IsDefined() || yamlnode["proxies"].IsDefined()))
            {
                explodeClash(yamlnode, nodes);
                processed = true;
            }
        }
    }
    catch (std::exception &e)
    {
        //writeLog(0, e.what(), LOG_LEVEL_DEBUG);
        //ignore
        throw;
    }
    try
    {
        std::string pattern = "\"?(inbounds)\"?:";
        if(!processed &&
            regFind(sub, pattern)) {
            pattern = "\"?(outbounds)\"?:";
            if(regFind(sub, pattern))
            {
                pattern = "\"?(route)\"?:";
                if(regFind(sub, pattern))
                {
                    rapidjson::Document document;
                    document.Parse(sub.c_str());
                    if(!document.HasParseError() && document.IsObject())
                    {
                        rapidjson::Value &value = document["outbounds"];
                        if(value.IsArray() && !value.Empty())
                        {
                            explodeSingbox(value, nodes);
                            processed = true;
                        }
                    }
                }
            }
        }
    }
    catch(std::exception &e)
    {
        throw;
    }
    //try to parse as a Loon/Surge style "name = type, host, port, ..." profile
    if(!processed && explodeNamedConfig(sub, nodes))
    {
        processed = true;
    }

    //try to parse as normal subscription
    if(!processed)
    {
        sub = urlSafeBase64Decode(sub);
        if(regFind(sub, "(?i)(vmess|shadowsocks|shadowsocksr|http|https|trojan|vless|hysteria2|wireguard|socks5|snell|anytls|mieru)\\s*?="))
        {
            if(explodeNamedConfig(sub, nodes))
                return;
        }
        strstream << sub;
        char delimiter = count(sub.begin(), sub.end(), '\n') < 1 ? count(sub.begin(), sub.end(), '\r') < 1 ? ' ' : '\r' : '\n';
        while(getline(strstream, strLink, delimiter))
        {
            Proxy node;
            if(strLink.rfind('\r') != std::string::npos)
                strLink.erase(strLink.size() - 1);
            explode(strLink, node);
            if(strLink.empty() || node.Type == ProxyType::Unknown)
            {
                continue;
            }
            nodes.emplace_back(std::move(node));
        }
    }
}
