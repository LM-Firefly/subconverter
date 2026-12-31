#include <algorithm>
#include <charconv>
#include <iostream>
#include <numeric>
#include <cmath>
#include <climits>
#include <cctype>
#include <map>
#include <unordered_set>

#include "config/regmatch.h"
#include "generator/config/subexport.h"
#include "generator/template/templates.h"
#include "handler/settings.h"
#include "parser/config/proxy.h"
#include "script/script_quickjs.h"
#include "utils/base64/base64.h"
#include "utils/bitwise.h"
#include "utils/file_extra.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/urlencode.h"
#include "utils/yamlcpp_extra.h"
#include "nodemanip.h"
#include "ruleconvert.h"

extern string_array ss_ciphers, ssr_ciphers;

const string_array clashr_protocols = {"origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"};
const string_array clashr_obfs = {"plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"};
const string_array clash_ssr_ciphers = {"rc4", "rc4-md5", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "bf-cfb", "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb", "cast5-cfb", "chacha20", "chacha20-ietf", "salsa20", "xchacha20", "none"};

// Shortest round-trip representation of a Sudoku padding rate in [0, 1].
static std::string paddingRateToString(double rate)
{
    char buf[32];
    auto result = std::to_chars(buf, buf + sizeof(buf), rate);
    if(result.ec != std::errc())
        return std::to_string(rate);
    return std::string(buf, result.ptr);
}

// QX tls-alpn hex encoding: each ALPN = length byte + ASCII bytes, all hex-encoded
static std::string alpnListToHex(const string_array &alpnList)
{
    static const char hex[] = "0123456789abcdef";
    std::string result;
    for(const auto &alpn : alpnList)
    {
        result += hex[(unsigned char)alpn.size() >> 4];
        result += hex[(unsigned char)alpn.size() & 0x0f];
        for(unsigned char c : alpn)
        {
            result += hex[c >> 4];
            result += hex[c & 0x0f];
        }
    }
    return result;
}

static void applyEncodedHeaders(const std::string &encoded, YAML::Node headersNode)
{
    if(encoded.empty())
        return;
    const auto pairs = split(encoded, ";");
    for(const auto &pair : pairs)
    {
        if(pair.empty())
            continue;
        const auto pos = pair.find('=');
        if(pos == std::string::npos)
            continue;
        const auto key = urlDecode(pair.substr(0, pos));
        const auto value = urlDecode(pair.substr(pos + 1));
        if(key.empty())
            continue;
        headersNode[key] = value;
    }
}

static void applyEncodedHeadersMultiValue(const std::string &encoded, YAML::Node headersNode)
{
    if(encoded.empty())
        return;
    const auto pairs = split(encoded, ";");
    for(const auto &pair : pairs)
    {
        if(pair.empty())
            continue;
        const auto pos = pair.find('=');
        if(pos == std::string::npos)
            continue;
        const auto key = urlDecode(pair.substr(0, pos));
        const auto value = urlDecode(pair.substr(pos + 1));
        if(key.empty())
            continue;
        headersNode[key].push_back(value);
    }
}

// Convert an encoded header map ("key=value;...") into Surge's "Header:Value" entries
static void appendEncodedHeaders(const std::string &encoded, string_array &headers, bool skip_host, bool skip_edge)
{
    if(encoded.empty())
        return;
    for(const auto &pair : split(encoded, ";"))
    {
        if(pair.empty())
            continue;
        const auto pos = pair.find('=');
        if(pos == std::string::npos)
            continue;
        const auto key = urlDecode(pair.substr(0, pos));
        const auto value = urlDecode(pair.substr(pos + 1));
        if(key.empty())
            continue;
        const auto lower_key = toLower(key);
        if(skip_host && lower_key == "host")
            continue;
        if(skip_edge && lower_key == "edge")
            continue;
        headers.push_back(key + ":" + value);
    }
}

// Append the Loon spellings of the xhttp extra options set on the node
static void appendLoonXhttpOptions(std::string &proxy, const Proxy &x)
{
    if(!x.XHTTPUplinkHTTPMethod.empty())
        proxy += ",xhttp-uplink-method=" + x.XHTTPUplinkHTTPMethod;
    if(!x.XHTTPScMinPostsIntervalMs.empty())
        proxy += ",xhttp-min-post-interval-ms=" + x.XHTTPScMinPostsIntervalMs;
    if(!x.XHTTPScMaxEachPostBytes.empty())
        proxy += ",xhttp-max-post-bytes=" + x.XHTTPScMaxEachPostBytes;
    if(!x.XHTTPUplinkDataPlacement.empty())
        proxy += ",xhttp-uplink-data-placement=" + x.XHTTPUplinkDataPlacement;
    if(!x.XHTTPUplinkDataKey.empty())
        proxy += ",xhttp-uplink-data-key=" + x.XHTTPUplinkDataKey;
    if(!x.XHTTPUplinkChunkSize.empty())
        proxy += ",xhttp-uplink-chunk-size=" + x.XHTTPUplinkChunkSize;
    if(!x.XHTTPXPaddingBytes.empty())
        proxy += ",xhttp-padding-bytes=" + x.XHTTPXPaddingBytes;
    if(!x.XHTTPXPaddingObfsMode.is_undef())
        proxy += ",xhttp-padding-obfs-mode=" + x.XHTTPXPaddingObfsMode.get_str();
    if(!x.XHTTPXPaddingPlacement.empty())
        proxy += ",xhttp-padding-placement=" + x.XHTTPXPaddingPlacement;
    if(!x.XHTTPXPaddingKey.empty())
        proxy += ",xhttp-padding-key=" + x.XHTTPXPaddingKey;
    if(!x.XHTTPXPaddingHeader.empty())
        proxy += ",xhttp-padding-header=" + x.XHTTPXPaddingHeader;
    if(!x.XHTTPXPaddingMethod.empty())
        proxy += ",xhttp-padding-method=" + x.XHTTPXPaddingMethod;
    if(!x.XHTTPNoGRPCHeader.is_undef())
        proxy += ",xhttp-no-grpc-header=" + x.XHTTPNoGRPCHeader.get_str();
    if(!x.XHTTPSessionPlacement.empty())
        proxy += ",xhttp-session-id-placement=" + x.XHTTPSessionPlacement;
    if(!x.XHTTPSessionKey.empty())
        proxy += ",xhttp-session-id-key=" + x.XHTTPSessionKey;
    if(!x.XHTTPSessionTable.empty())
        proxy += ",xhttp-session-id-table=" + x.XHTTPSessionTable;
    if(!x.XHTTPSessionLength.empty())
        proxy += ",xhttp-session-id-length=" + x.XHTTPSessionLength;
    if(!x.XHTTPSeqPlacement.empty())
        proxy += ",xhttp-seq-placement=" + x.XHTTPSeqPlacement;
    if(!x.XHTTPSeqKey.empty())
        proxy += ",xhttp-seq-key=" + x.XHTTPSeqKey;
    for(const auto &pair : split(x.XHTTPHeaders, ";"))
    {
        if(pair.empty())
            continue;
        const auto pos = pair.find('=');
        if(pos == std::string::npos)
            continue;
        const auto key = urlDecode(pair.substr(0, pos));
        const auto value = urlDecode(pair.substr(pos + 1));
        if(key.empty() || toLower(key) == "host")
            continue;
        proxy += ",xhttp-header=\"" + key + ": " + value + "\"";
    }
}

// Loon tls-profile only accepts its named ClientHello profiles; other client-fingerprint values have no Loon spelling.
static void appendLoonTlsProfile(std::string &proxy, const Proxy &x)
{
    if(x.ClientFingerprint.empty())
        return;
    const std::string profile = toLower(x.ClientFingerprint);
    for(const char *name : {"global", "default", "safari-ios18", "safari-ios-26", "chrome", "chrome147"})
    {
        if(profile == name)
        {
            proxy += ",tls-profile=" + x.ClientFingerprint;
            return;
        }
    }
}

// plugin-opts are kept as "key=value;key=value"; getUrlArg only understands query strings.
static std::string getPluginOpt(const std::string &opts, const std::string &key)
{
    for(const auto &pair : split(opts, ";"))
    {
        const auto pos = pair.find('=');
        if(pos == std::string::npos)
            continue;
        if(trim(pair.substr(0, pos)) == key)
            return trim(pair.substr(pos + 1));
    }
    return "";
}

// ShadowTLS companion parameters (shadow-tls-*), spelled the same way by Surge and Loon.
// surge_style selects Surge's ", " separators; the Loon style also carries udp-port.
// The parameters may live on the node or inside the plugin-opts of a shadow-tls plugin node.
static void appendShadowTlsOptions(std::string &proxy, const Proxy &x, bool surge_style)
{
    std::string password = x.ObfsPassword, sni = x.Host;
    int version = x.ObfsVersion;
    if(password.empty() && x.Plugin == "shadow-tls")
    {
        password = getPluginOpt(x.PluginOption, "password");
        if(sni.empty())
            sni = getPluginOpt(x.PluginOption, "host");
        if(version == 0)
            version = std::atoi(getPluginOpt(x.PluginOption, "version").c_str());
    }
    if(password.empty())
        return;
    const std::string sep = surge_style ? ", " : ",";
    proxy += sep + "shadow-tls-password=" + password;
    if(!sni.empty())
        proxy += sep + "shadow-tls-sni=" + sni;
    if(version > 0)
        proxy += sep + "shadow-tls-version=" + std::to_string(version);
    if(!surge_style && x.UDPPort > 0)
        proxy += sep + "udp-port=" + std::to_string(x.UDPPort);
}

// TLS ClientHello extras shared by Surge TLS-based policies (see the Surge TLS manual).
// client-fingerprint is named after the client version: auto / apple-26 / chromium-155 / none.
// Surge understands only those four spellings, so any other profile (firefox, ...) falls back to auto.
static void appendSurgeTlsExtras(std::string &proxy, const Proxy &x)
{
    if(!x.ClientFingerprint.empty())
    {
        const std::string fp = toLower(x.ClientFingerprint);
        std::string value = "auto";
        if(fp == "none")
            value = "none";
        else if(fp == "safari" || fp == "ios" || fp == "macos" || fp == "apple" || fp == "webkit"
            || fp == "safari-ios18" || fp == "safari-ios-26" || fp == "apple-26")
            value = "apple-26";
        else if(fp == "chrome" || fp == "chromium" || fp == "chrome147" || fp == "edge" || fp == "brave"
            || fp == "vivaldi" || fp == "qq" || fp == "360" || fp == "android" || fp == "chromium-155")
            value = "chromium-155";
        proxy += ", client-fingerprint=" + value;
    }
    if(!x.EchConfig.empty())
        proxy += ", ech-config=" + x.EchConfig;
}

std::string vmessLinkConstruct(const std::string &remarks, const std::string &add, const std::string &port, const std::string &type, const std::string &id, const std::string &aid, const std::string &net, const std::string &path, const std::string &host, const std::string &tls, const std::string &sni = "", const std::string &alpn = "", const std::string &fp = "", const std::string &skip_cert_verify = "", const std::string &udp = "", const std::string &tfo = "", const std::string &ip_version = "", const std::string &packet_encoding = "", const std::string &authenticated_length = "", const std::string &global_padding = "", const std::string &ech_enable = "", const std::string &ech_config = "", const std::string &client_fingerprint = "")
{
    rapidjson::StringBuffer sb;
    rapidjson::Writer<rapidjson::StringBuffer> writer(sb);
    writer.StartObject();
    writer.Key("v");
    writer.String("2");
    writer.Key("ps");
    writer.String(remarks.data());
    writer.Key("add");
    writer.String(add.data());
    writer.Key("port");
    writer.String(port.data());
    writer.Key("type");
    writer.String(type.empty() ? "none" : type.data());
    writer.Key("id");
    writer.String(id.data());
    writer.Key("aid");
    writer.String(aid.data());
    writer.Key("net");
    writer.String(net.empty() ? "tcp" : net.data());
    writer.Key("path");
    writer.String(path.data());
    writer.Key("host");
    writer.String(host.data());
    writer.Key("tls");
    writer.String(tls.data());
    if(!sni.empty())
    {
        writer.Key("sni");
        writer.String(sni.data());
    }
    if(!alpn.empty())
    {
        writer.Key("alpn");
        writer.String(alpn.data());
    }
    if(!fp.empty())
    {
        writer.Key("fp");
        writer.String(fp.data());
    }
    if(!skip_cert_verify.empty())
    {
        writer.Key("skip-cert-verify");
        writer.String(skip_cert_verify.data());
    }
    if(!udp.empty())
    {
        writer.Key("udp");
        writer.String(udp.data());
    }
    if(!tfo.empty())
    {
        writer.Key("tfo");
        writer.String(tfo.data());
    }
    if(!ip_version.empty())
    {
        writer.Key("ip-version");
        writer.String(ip_version.data());
    }
    if(!packet_encoding.empty())
    {
        writer.Key("packet-encoding");
        writer.String(packet_encoding.data());
    }
    if(!authenticated_length.empty())
    {
        writer.Key("authenticated-length");
        writer.String(authenticated_length.data());
    }
    if(!global_padding.empty())
    {
        writer.Key("global-padding");
        writer.String(global_padding.data());
    }
    if(!ech_enable.empty())
    {
        writer.Key("ech-enable");
        writer.String(ech_enable.data());
    }
    if(!ech_config.empty())
    {
        writer.Key("ech-config");
        writer.String(ech_config.data());
    }
    if(!client_fingerprint.empty())
    {
        writer.Key("client-fingerprint");
        writer.String(client_fingerprint.data());
    }
    writer.EndObject();
    return sb.GetString();
}

bool matchRange(const std::string &range, int target)
{
    string_array vArray = split(range, ",");
    bool match = false;
    std::string range_begin_str, range_end_str;
    int range_begin, range_end;
    static const std::string reg_num = "-?\\d+", reg_range = "(\\d+)-(\\d+)", reg_not = "\\!-?(\\d+)", reg_not_range = "\\!(\\d+)-(\\d+)", reg_less = "(\\d+)-", reg_more = "(\\d+)\\+";
    for(std::string &x : vArray)
    {
        if(regMatch(x, reg_num))
        {
            if(to_int(x, INT_MAX) == target)
                match = true;
        }
        else if(regMatch(x, reg_range))
        {
            regGetMatch(x, reg_range, 3, 0, &range_begin_str, &range_end_str);
            range_begin = to_int(range_begin_str, INT_MAX);
            range_end = to_int(range_end_str, INT_MIN);
            if(target >= range_begin && target <= range_end)
                match = true;
        }
        else if(regMatch(x, reg_not))
        {
            match = true;
            if(to_int(regReplace(x, reg_not, "$1"), INT_MAX) == target)
                match = false;
        }
        else if(regMatch(x, reg_not_range))
        {
            match = true;
            regGetMatch(x, reg_range, 3, 0, &range_begin_str, &range_end_str);
            range_begin = to_int(range_begin_str, INT_MAX);
            range_end = to_int(range_end_str, INT_MIN);
            if(target >= range_begin && target <= range_end)
                match = false;
        }
        else if(regMatch(x, reg_less))
        {
            if(to_int(regReplace(x, reg_less, "$1"), INT_MAX) >= target)
                match = true;
        }
        else if(regMatch(x, reg_more))
        {
            if(to_int(regReplace(x, reg_more, "$1"), INT_MIN) <= target)
                match = true;
        }
    }
    return match;
}

bool applyMatcher(const std::string &rule, std::string &real_rule, const Proxy &node)
{
    std::string target, ret_real_rule;
    static const std::string groupid_regex = R"(^!!(?:GROUPID|INSERT)=([\d\-+!,]+)(?:!!(.*))?$)", group_regex = R"(^!!(?:GROUP)=(.+?)(?:!!(.*))?$)";
    static const std::string type_regex = R"(^!!(?:TYPE)=(.+?)(?:!!(.*))?$)", port_regex = R"(^!!(?:PORT)=(.+?)(?:!!(.*))?$)", server_regex = R"(^!!(?:SERVER)=(.+?)(?:!!(.*))?$)";
    static const std::map<ProxyType, const char *> types = {
        {ProxyType::Shadowsocks,  "SS"},
        {ProxyType::ShadowsocksR, "SSR"},
        {ProxyType::VMess,        "VMESS"},
        {ProxyType::Trojan,       "TROJAN"},
        {ProxyType::Snell,        "SNELL"},
        {ProxyType::HTTP,         "HTTP"},
        {ProxyType::HTTPS,        "HTTPS"},
        {ProxyType::SOCKS5,       "SOCKS5"},
        {ProxyType::WireGuard,    "WIREGUARD"},
        {ProxyType::Hysteria,     "HYSTERIA"},
        {ProxyType::Hysteria2,   "HYSTERIA2"},
        {ProxyType::Masque,       "MASQUE"},
        {ProxyType::TUIC, "TUIC"},
        {ProxyType::AnyTLS, "ANYTLS"},
        {ProxyType::OpenVPN, "OPENVPN"},
        {ProxyType::SSH, "SSH"},
        {ProxyType::Tailscale, "TAILSCALE"},
        {ProxyType::ZeroTier, "ZEROTIER"},
        {ProxyType::VLESS, "VLESS"},
        {ProxyType::Mieru, "MIERU"},
        {ProxyType::Sudoku, "SUDOKU"},
        {ProxyType::TrustTunnel,  "TRUSTTUNNEL"},
        {ProxyType::ShadowQuic, "SHADOWQUIC"},
        {ProxyType::EasyTier, "EASYTIER"},
        {ProxyType::Naive, "NAIVE"},
        {ProxyType::Tsubasa, "TSUBASA"}
    };
    if(startsWith(rule, "!!GROUP="))
    {
        regGetMatch(rule, group_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        return regFind(node.Group, target);
    }
    else if(startsWith(rule, "!!GROUPID=") || startsWith(rule, "!!INSERT="))
    {
        int dir = startsWith(rule, "!!INSERT=") ? -1 : 1;
        regGetMatch(rule, groupid_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        return matchRange(target, dir * node.GroupId);
    }
    else if(startsWith(rule, "!!TYPE="))
    {
        regGetMatch(rule, type_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        if(node.Type == ProxyType::Unknown)
            return false;
        return regMatch(types.at(node.Type), target);
    }
    else if(startsWith(rule, "!!PORT="))
    {
        regGetMatch(rule, port_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        return matchRange(target, node.Port);
    }
    else if(startsWith(rule, "!!SERVER="))
    {
        regGetMatch(rule, server_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        return regFind(node.Hostname, target);
    }
    else
        real_rule = rule;
    return true;
}

void processRemark(std::string &remark, const string_array &remarks_list, bool proc_comma = true)
{
    // Replace every '=' with '-' in the remark string to avoid parse errors from the clients.
    //     Surge is tested to yield an error when handling '=' in the remark string,
    //     not sure if other clients have the same problem.
    std::replace(remark.begin(), remark.end(), '=', '-');

    if(proc_comma)
    {
        if(remark.find(',') != std::string::npos)
        {
            remark.insert(0, "\"");
            remark.append("\"");
        }
    }
    std::string tempRemark = remark;
    int cnt = 2;
    while(std::find(remarks_list.cbegin(), remarks_list.cend(), tempRemark) != remarks_list.cend())
    {
        tempRemark = remark + " " + std::to_string(cnt);
        cnt++;
    }
    remark = tempRemark;
}

void groupGenerate(const std::string &rule, std::vector<Proxy> &nodelist, string_array &filtered_nodelist, bool add_direct, extra_settings &ext)
{
    std::string real_rule;
    if(startsWith(rule, "[]") && add_direct)
    {
        filtered_nodelist.emplace_back(rule.substr(2));
    }
#ifndef NO_JS_RUNTIME
    else if(startsWith(rule, "script:") && ext.authorized)
    {
        script_safe_runner(ext.js_runtime, ext.js_context, [&](qjs::Context &ctx){
            std::string script = fileGet(rule.substr(7), true);
            try
            {
                ctx.eval(script);
                auto filter = (std::function<std::string(const std::vector<Proxy>&)>) ctx.eval("filter");
                std::string result_list = filter(nodelist);
                filtered_nodelist = split(regTrim(result_list), "\n");
            }
            catch (qjs::exception)
            {
                script_print_stack(ctx);
            }
        }, global.scriptCleanContext);
    }
#endif // NO_JS_RUNTIME
    else
    {
        for(Proxy &x : nodelist)
        {
            if(applyMatcher(rule, real_rule, x) && (real_rule.empty() || regFind(x.Remark, real_rule)) && std::find(filtered_nodelist.begin(), filtered_nodelist.end(), x.Remark) == filtered_nodelist.end())
                filtered_nodelist.emplace_back(x.Remark);
        }
    }
}

// Fill xhttp-opts for mihomo; shared by the vless/vmess/trojan xhttp transports
static void applyClashXhttpOptions(YAML::Node &singleproxy, const Proxy &x)
{
    singleproxy["xhttp-opts"]["path"] = x.Path.empty() ? "/" : x.Path;
    if(!x.Host.empty())
        singleproxy["xhttp-opts"]["host"] = x.Host;
    if(!x.XHTTPHeaders.empty())
    {
        string_array header_pairs = split(x.XHTTPHeaders, ";");
        for(const auto &pair : header_pairs)
        {
            if(pair.empty())
                continue;
            const auto pos = pair.find('=');
            if(pos == std::string::npos)
                continue;
            const auto key = urlDecode(pair.substr(0, pos));
            const auto value = urlDecode(pair.substr(pos + 1));
            if(key.empty())
                continue;
            if(toLower(key) == "host")
                continue;
            singleproxy["xhttp-opts"]["headers"][key] = value;
        }
    }
    if(!x.GRPCMode.empty())
        singleproxy["xhttp-opts"]["mode"] = x.GRPCMode;
    if(!x.XHTTPNoGRPCHeader.is_undef())
        singleproxy["xhttp-opts"]["no-grpc-header"] = x.XHTTPNoGRPCHeader.get();
    if(!x.XHTTPXPaddingBytes.empty())
        singleproxy["xhttp-opts"]["x-padding-bytes"] = x.XHTTPXPaddingBytes;
    if(!x.XHTTPXPaddingObfsMode.is_undef())
        singleproxy["xhttp-opts"]["x-padding-obfs-mode"] = x.XHTTPXPaddingObfsMode.get();
    if(!x.XHTTPXPaddingKey.empty())
        singleproxy["xhttp-opts"]["x-padding-key"] = x.XHTTPXPaddingKey;
    if(!x.XHTTPXPaddingHeader.empty())
        singleproxy["xhttp-opts"]["x-padding-header"] = x.XHTTPXPaddingHeader;
    if(!x.XHTTPXPaddingPlacement.empty())
        singleproxy["xhttp-opts"]["x-padding-placement"] = x.XHTTPXPaddingPlacement;
    if(!x.XHTTPXPaddingMethod.empty())
        singleproxy["xhttp-opts"]["x-padding-method"] = x.XHTTPXPaddingMethod;
    if(!x.XHTTPUplinkHTTPMethod.empty())
        singleproxy["xhttp-opts"]["uplink-http-method"] = x.XHTTPUplinkHTTPMethod;
    if(!x.XHTTPSessionPlacement.empty())
        singleproxy["xhttp-opts"]["session-placement"] = x.XHTTPSessionPlacement;
    if(!x.XHTTPSessionKey.empty())
        singleproxy["xhttp-opts"]["session-key"] = x.XHTTPSessionKey;
    if(!x.XHTTPSessionTable.empty())
        singleproxy["xhttp-opts"]["session-table"] = x.XHTTPSessionTable;
    if(!x.XHTTPSessionLength.empty())
        singleproxy["xhttp-opts"]["session-length"] = x.XHTTPSessionLength;
    if(!x.XHTTPSeqPlacement.empty())
        singleproxy["xhttp-opts"]["seq-placement"] = x.XHTTPSeqPlacement;
    if(!x.XHTTPSeqKey.empty())
        singleproxy["xhttp-opts"]["seq-key"] = x.XHTTPSeqKey;
    if(!x.XHTTPUplinkDataPlacement.empty())
        singleproxy["xhttp-opts"]["uplink-data-placement"] = x.XHTTPUplinkDataPlacement;
    if(!x.XHTTPUplinkDataKey.empty())
        singleproxy["xhttp-opts"]["uplink-data-key"] = x.XHTTPUplinkDataKey;
    if(!x.XHTTPUplinkChunkSize.empty())
        singleproxy["xhttp-opts"]["uplink-chunk-size"] = x.XHTTPUplinkChunkSize;
    if(!x.XHTTPScMaxEachPostBytes.empty())
        singleproxy["xhttp-opts"]["sc-max-each-post-bytes"] = x.XHTTPScMaxEachPostBytes;
    if(!x.XHTTPScMaxBufferedPosts.empty())
        singleproxy["xhttp-opts"]["sc-max-buffered-posts"] = x.XHTTPScMaxBufferedPosts;
    if(!x.XHTTPScMinPostsIntervalMs.empty())
        singleproxy["xhttp-opts"]["sc-min-posts-interval-ms"] = x.XHTTPScMinPostsIntervalMs;
    if(x.XHTTPMaxReceiveBufferPerStream > 0)
        singleproxy["xhttp-opts"]["max-receive-buffer-per-stream"] = (int)x.XHTTPMaxReceiveBufferPerStream;
    if(!x.XHTTPReuseMaxConnections.empty() || !x.XHTTPReuseMaxConcurrency.empty() || !x.XHTTPReuseCMaxReuseTimes.empty() || !x.XHTTPReuseHMaxRequestTimes.empty() || !x.XHTTPReuseHMaxReusableSecs.empty() || x.XHTTPReuseHKeepAlivePeriod > 0)
    {
        if(!x.XHTTPReuseMaxConnections.empty())
            singleproxy["xhttp-opts"]["reuse-settings"]["max-connections"] = x.XHTTPReuseMaxConnections;
        if(!x.XHTTPReuseMaxConcurrency.empty())
            singleproxy["xhttp-opts"]["reuse-settings"]["max-concurrency"] = x.XHTTPReuseMaxConcurrency;
        if(!x.XHTTPReuseCMaxReuseTimes.empty())
            singleproxy["xhttp-opts"]["reuse-settings"]["c-max-reuse-times"] = x.XHTTPReuseCMaxReuseTimes;
        if(!x.XHTTPReuseHMaxRequestTimes.empty())
            singleproxy["xhttp-opts"]["reuse-settings"]["h-max-request-times"] = x.XHTTPReuseHMaxRequestTimes;
        if(!x.XHTTPReuseHMaxReusableSecs.empty())
            singleproxy["xhttp-opts"]["reuse-settings"]["h-max-reusable-secs"] = x.XHTTPReuseHMaxReusableSecs;
        if(x.XHTTPReuseHKeepAlivePeriod > 0)
            singleproxy["xhttp-opts"]["reuse-settings"]["h-keep-alive-period"] = (int)x.XHTTPReuseHKeepAlivePeriod;
    }
    if(x.XHTTPDownloadMaxReceiveBufferPerStream >= 0)
        singleproxy["xhttp-opts"]["download-settings"]["max-receive-buffer-per-stream"] = x.XHTTPDownloadMaxReceiveBufferPerStream;
    if(!x.XHTTPDownloadPath.empty())
        singleproxy["xhttp-opts"]["download-settings"]["path"] = x.XHTTPDownloadPath;
    if(!x.XHTTPDownloadHost.empty())
        singleproxy["xhttp-opts"]["download-settings"]["host"] = x.XHTTPDownloadHost;
    if(!x.XHTTPDownloadHeaders.empty())
    {
        string_array header_pairs = split(x.XHTTPDownloadHeaders, ";");
        for(const auto &pair : header_pairs)
        {
            if(pair.empty())
                continue;
            const auto pos = pair.find('=');
            if(pos == std::string::npos)
                continue;
            const auto key = urlDecode(pair.substr(0, pos));
            const auto value = urlDecode(pair.substr(pos + 1));
            if(key.empty())
                continue;
            if(toLower(key) == "host")
                continue;
            singleproxy["xhttp-opts"]["download-settings"]["headers"][key] = value;
        }
    }
    if(!x.XHTTPDownloadReuseMaxConnections.empty() || !x.XHTTPDownloadReuseMaxConcurrency.empty() || !x.XHTTPDownloadReuseCMaxReuseTimes.empty() || !x.XHTTPDownloadReuseHMaxRequestTimes.empty() || !x.XHTTPDownloadReuseHMaxReusableSecs.empty() || x.XHTTPDownloadReuseHKeepAlivePeriod > 0)
    {
        if(!x.XHTTPDownloadReuseMaxConnections.empty())
            singleproxy["xhttp-opts"]["download-settings"]["reuse-settings"]["max-connections"] = x.XHTTPDownloadReuseMaxConnections;
        if(!x.XHTTPDownloadReuseMaxConcurrency.empty())
            singleproxy["xhttp-opts"]["download-settings"]["reuse-settings"]["max-concurrency"] = x.XHTTPDownloadReuseMaxConcurrency;
        if(!x.XHTTPDownloadReuseCMaxReuseTimes.empty())
            singleproxy["xhttp-opts"]["download-settings"]["reuse-settings"]["c-max-reuse-times"] = x.XHTTPDownloadReuseCMaxReuseTimes;
        if(!x.XHTTPDownloadReuseHMaxRequestTimes.empty())
            singleproxy["xhttp-opts"]["download-settings"]["reuse-settings"]["h-max-request-times"] = x.XHTTPDownloadReuseHMaxRequestTimes;
        if(!x.XHTTPDownloadReuseHMaxReusableSecs.empty())
            singleproxy["xhttp-opts"]["download-settings"]["reuse-settings"]["h-max-reusable-secs"] = x.XHTTPDownloadReuseHMaxReusableSecs;
        if(x.XHTTPDownloadReuseHKeepAlivePeriod > 0)
            singleproxy["xhttp-opts"]["download-settings"]["reuse-settings"]["h-keep-alive-period"] = (int)x.XHTTPDownloadReuseHKeepAlivePeriod;
    }
    if(!x.XHTTPDownloadServer.empty())
        singleproxy["xhttp-opts"]["download-settings"]["server"] = x.XHTTPDownloadServer;
    if(x.XHTTPDownloadPort != 0)
        singleproxy["xhttp-opts"]["download-settings"]["port"] = x.XHTTPDownloadPort;
    if(!x.XHTTPDownloadTLS.is_undef())
        singleproxy["xhttp-opts"]["download-settings"]["tls"] = x.XHTTPDownloadTLS.get();
    for(const auto &alpn : x.XHTTPDownloadALPN)
        singleproxy["xhttp-opts"]["download-settings"]["alpn"].push_back(alpn);
    if(!x.XHTTPDownloadECHEnable.is_undef() || !x.XHTTPDownloadECHConfig.empty() || !x.XHTTPDownloadECHQueryServerName.empty())
    {
        if(!x.XHTTPDownloadECHEnable.is_undef())
            singleproxy["xhttp-opts"]["download-settings"]["ech-opts"]["enable"] = x.XHTTPDownloadECHEnable.get();
        if(!x.XHTTPDownloadECHConfig.empty())
            singleproxy["xhttp-opts"]["download-settings"]["ech-opts"]["config"] = x.XHTTPDownloadECHConfig;
        if(!x.XHTTPDownloadECHQueryServerName.empty())
            singleproxy["xhttp-opts"]["download-settings"]["ech-opts"]["query-server-name"] = x.XHTTPDownloadECHQueryServerName;
    }
    if(!x.XHTTPDownloadRealityPublicKey.empty() || !x.XHTTPDownloadRealityShortID.empty() || !x.XHTTPDownloadRealitySpiderX.empty() || !x.XHTTPDownloadRealitySupportX25519Mlkem768.is_undef())
    {
        if(!x.XHTTPDownloadRealityPublicKey.empty())
            singleproxy["xhttp-opts"]["download-settings"]["reality-opts"]["public-key"] = x.XHTTPDownloadRealityPublicKey;
        if(!x.XHTTPDownloadRealityShortID.empty())
        {
            singleproxy["xhttp-opts"]["download-settings"]["reality-opts"]["short-id"] = x.XHTTPDownloadRealityShortID;
        }
        if(!x.XHTTPDownloadRealitySpiderX.empty())
            singleproxy["xhttp-opts"]["download-settings"]["reality-opts"]["spiderX"] = x.XHTTPDownloadRealitySpiderX;
        if(!x.XHTTPDownloadRealitySupportX25519Mlkem768.is_undef())
            singleproxy["xhttp-opts"]["download-settings"]["reality-opts"]["support-x25519mlkem768"] = x.XHTTPDownloadRealitySupportX25519Mlkem768.get();
    }
    if(!x.XHTTPDownloadSkipCertVerify.is_undef())
        singleproxy["xhttp-opts"]["download-settings"]["skip-cert-verify"] = x.XHTTPDownloadSkipCertVerify.get();
    if(!x.XHTTPDownloadNameCertVerify.empty())
        singleproxy["xhttp-opts"]["download-settings"]["name-cert-verify"] = x.XHTTPDownloadNameCertVerify;
    if(!x.XHTTPDownloadFingerprint.empty())
        singleproxy["xhttp-opts"]["download-settings"]["fingerprint"] = x.XHTTPDownloadFingerprint;
    if(!x.XHTTPDownloadCertificate.empty())
        singleproxy["xhttp-opts"]["download-settings"]["certificate"] = x.XHTTPDownloadCertificate;
    if(!x.XHTTPDownloadPrivateKey.empty())
        singleproxy["xhttp-opts"]["download-settings"]["private-key"] = x.XHTTPDownloadPrivateKey;
    if(!x.XHTTPDownloadServerName.empty())
        singleproxy["xhttp-opts"]["download-settings"]["servername"] = x.XHTTPDownloadServerName;
    if(!x.XHTTPDownloadClientFingerprint.empty())
        singleproxy["xhttp-opts"]["download-settings"]["client-fingerprint"] = x.XHTTPDownloadClientFingerprint;
}

void proxyToClash(std::vector<Proxy> &nodes, YAML::Node &yamlnode, const ProxyGroupConfigs &extra_proxy_group, bool clashR, extra_settings &ext)
{
    YAML::Node proxies, original_groups;
    std::vector<Proxy> nodelist;
    string_array remarks_list;
    /// proxies style
    bool proxy_block = false, proxy_compact = false, group_block = false, group_compact = false;
    switch(hash_(ext.clash_proxies_style))
    {
    case "block"_hash:
        proxy_block = true;
        break;
    default:
    case "flow"_hash:
        break;
    case "compact"_hash:
        proxy_compact = true;
        break;
    }
    switch(hash_(ext.clash_proxy_groups_style))
    {
        case "block"_hash:
            group_block = true;
            break;
        default:
        case "flow"_hash:
            break;
        case "compact"_hash:
            group_compact = true;
            break;
    }

    for(Proxy &x : nodes)
    {
        YAML::Node singleproxy;

        std::string type = getProxyTypeName(x.Type);
        std::string pluginopts = replaceAllDistinct(x.PluginOption, ";", "&");
        if(ext.append_proxy_type)
            x.Remark = "[" + type + "] " + x.Remark;

        processRemark(x.Remark, remarks_list, false);

        tribool udp = ext.udp, tfo = ext.tfo, scv = ext.skip_cert_verify, xudp = ext.xudp;
        udp.define(x.UDP);
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);
        xudp.define(x.XUDP);

        if(!x.UnderlyingProxy.empty())
            singleproxy["dialer-proxy"] = x.UnderlyingProxy;
        singleproxy["name"] = x.Remark;
        singleproxy["server"] = trimOf(trimOf(x.Hostname, '['), ']');
        singleproxy["port"] = x.Port;
        YAML::Node smuxNode;
        std::string sni, fingerprint, clientFingerprint, headers_v2ray, headers_gost;
        std::string v2ray_http_upgrade, v2ray_http_upgrade_fast_open;

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            //latest clash core removed support for chacha20 encryption
            if(ext.filter_deprecated && x.EncryptMethod == "chacha20")
                continue;
            singleproxy["type"] = "ss";
            singleproxy["cipher"] = x.EncryptMethod;
            singleproxy["password"] = x.Password;
            if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
                singleproxy["password"].SetTag("str");
            switch(hash_(x.Plugin))
            {
            case "simple-obfs"_hash:
            case "obfs-local"_hash:
                singleproxy["plugin"] = "obfs";
                singleproxy["plugin-opts"]["mode"] = urlDecode(getUrlArg(pluginopts, "obfs"));
                singleproxy["plugin-opts"]["host"] = urlDecode(getUrlArg(pluginopts, "obfs-host"));
                break;
            case "v2ray-plugin"_hash:
                singleproxy["plugin"] = "v2ray-plugin";
                singleproxy["plugin-opts"]["mode"] = getUrlArg(pluginopts, "mode");
                singleproxy["plugin-opts"]["host"] = getUrlArg(pluginopts, "host");
                singleproxy["plugin-opts"]["path"] = getUrlArg(pluginopts, "path");
                singleproxy["plugin-opts"]["tls"] = pluginopts.find("tls") != std::string::npos;
                singleproxy["plugin-opts"]["mux"] = pluginopts.find("mux") != std::string::npos;
                if(!x.AllowInsecure.is_undef())
                    singleproxy["plugin-opts"]["skip-cert-verify"] = x.AllowInsecure.get();
                else if(!scv.is_undef())
                    singleproxy["plugin-opts"]["skip-cert-verify"] = scv.get();
                {
                    std::string name_cert_verify = getUrlArg(pluginopts, "name-cert-verify");
                    if(!name_cert_verify.empty())
                        singleproxy["plugin-opts"]["name-cert-verify"] = name_cert_verify;
                }
                if(!x.Fingerprint.empty())
                    singleproxy["plugin-opts"]["fingerprint"] = x.Fingerprint;
                if(!x.ServerName.empty())
                    singleproxy["plugin-opts"]["server_name"] = x.ServerName;
                if(!x.Certificate.empty())
                    singleproxy["plugin-opts"]["certificate"] = x.Certificate;
                if(!x.CertificateKey.empty())
                    singleproxy["plugin-opts"]["private-key"] = x.CertificateKey;
                {
                    std::string certificate = getUrlArg(pluginopts, "certificate");
                    if(!certificate.empty())
                        singleproxy["plugin-opts"]["certificate"] = certificate;
                    std::string private_key = getUrlArg(pluginopts, "private-key");
                    if(!private_key.empty())
                        singleproxy["plugin-opts"]["private-key"] = private_key;
                }
                v2ray_http_upgrade = getUrlArg(pluginopts, "v2ray-http-upgrade");
                if(!v2ray_http_upgrade.empty())
                    singleproxy["plugin-opts"]["v2ray-http-upgrade"] = v2ray_http_upgrade != "false" && v2ray_http_upgrade != "0";
                v2ray_http_upgrade_fast_open = getUrlArg(pluginopts, "v2ray-http-upgrade-fast-open");
                if(!v2ray_http_upgrade_fast_open.empty())
                    singleproxy["plugin-opts"]["v2ray-http-upgrade-fast-open"] = v2ray_http_upgrade_fast_open != "false" && v2ray_http_upgrade_fast_open != "0";
                if(!x.EchConfig.empty() || !x.EchEnable.is_undef())
                {
                    if(!x.EchEnable.is_undef())
                        singleproxy["plugin-opts"]["ech-opts"]["enable"] = x.EchEnable.get();
                    if(!x.EchConfig.empty())
                        singleproxy["plugin-opts"]["ech-opts"]["config"] = x.EchConfig;
                    if(!x.EchQueryServerName.empty())
                        singleproxy["plugin-opts"]["ech-opts"]["query-server-name"] = x.EchQueryServerName;
                }
                {
                    std::string query_server_name = getUrlArg(pluginopts, "ech-query-server-name");
                    if(!query_server_name.empty())
                        singleproxy["plugin-opts"]["ech-opts"]["query-server-name"] = query_server_name;
                }
                {
                    std::string headers_str = getUrlArg(pluginopts, "headers");
                    if(!headers_str.empty())
                    {
                        rapidjson::Document d;
                        d.Parse(urlDecode(headers_str).c_str());
                        if(!d.HasParseError() && d.IsObject())
                        {
                            for (auto& m : d.GetObject())
                            {
                                if (m.value.IsString())
                                {
                                    singleproxy["plugin-opts"]["headers"][m.name.GetString()] = m.value.GetString();
                                }
                            }
                        }
                    }
                }
                if(!x.V2rayHttpUpgrade.is_undef())
                    singleproxy["plugin-opts"]["v2ray-http-upgrade"] = x.V2rayHttpUpgrade.get();
                if(!x.V2rayHttpUpgradeFastOpen.is_undef())
                    singleproxy["plugin-opts"]["v2ray-http-upgrade-fast-open"] = x.V2rayHttpUpgradeFastOpen.get();
                if(!x.ClientFingerprint.empty())
                    singleproxy["client-fingerprint"] = x.ClientFingerprint;
                else if(!x.Fingerprint.empty() && singleproxy["plugin-opts"]["tls"].IsDefined() && singleproxy["plugin-opts"]["tls"].as<bool>())
                    singleproxy["client-fingerprint"] = x.Fingerprint;
                break;
            case "shadow-tls"_hash:
                singleproxy["plugin"] = "shadow-tls";
                singleproxy["plugin-opts"]["host"] = getUrlArg(pluginopts, "host");
                singleproxy["plugin-opts"]["password"] = getUrlArg(pluginopts, "password");
                singleproxy["plugin-opts"]["version"] = getUrlArg(pluginopts, "version");
                {
                    std::string alpn = getUrlArg(pluginopts, "alpn");
                    if(!alpn.empty())
                    {
                        string_size pos = 0, next_pos = 0;
                        int index = 0;
                        while((next_pos = alpn.find(",", pos)) != std::string::npos)
                        {
                            std::string value = alpn.substr(pos, next_pos - pos);
                            singleproxy["plugin-opts"]["alpn"][index] = trim(value);
                            pos = next_pos + 1;
                            index++;
                        }
                        std::string value = alpn.substr(pos);
                        singleproxy["plugin-opts"]["alpn"][index] = trim(value);
                    }
                }
                sni = getUrlArg(pluginopts, "sni");
                if(!sni.empty())
                    singleproxy["plugin-opts"]["sni"] = sni;
                fingerprint = getUrlArg(pluginopts, "fingerprint");
                if(!fingerprint.empty())
                    singleproxy["plugin-opts"]["fingerprint"] = fingerprint;
                if(!x.Fingerprint.empty())
                    singleproxy["plugin-opts"]["fingerprint"] = x.Fingerprint;
                if(!scv.is_undef())
                    singleproxy["plugin-opts"]["skip-cert-verify"] = scv.get();
                {
                    std::string name_cert_verify = getUrlArg(pluginopts, "name-cert-verify");
                    if(!name_cert_verify.empty())
                        singleproxy["plugin-opts"]["name-cert-verify"] = name_cert_verify;
                }
                if(!x.Certificate.empty())
                    singleproxy["plugin-opts"]["certificate"] = x.Certificate;
                if(!x.CertificateKey.empty())
                    singleproxy["plugin-opts"]["private-key"] = x.CertificateKey;
                {
                    std::string certificate = getUrlArg(pluginopts, "certificate");
                    if(!certificate.empty())
                        singleproxy["plugin-opts"]["certificate"] = certificate;
                    std::string private_key = getUrlArg(pluginopts, "private-key");
                    if(!private_key.empty())
                        singleproxy["plugin-opts"]["private-key"] = private_key;
                }
                clientFingerprint = getUrlArg(pluginopts, "client-fingerprint");
                if(!clientFingerprint.empty())
                    singleproxy["plugin-opts"]["client-fingerprint"] = clientFingerprint;
                break;
            case "gost-plugin"_hash:
                singleproxy["plugin"] = "gost-plugin";
                singleproxy["plugin-opts"]["mode"] = getUrlArg(pluginopts, "mode");
                singleproxy["plugin-opts"]["host"] = getUrlArg(pluginopts, "host");
                singleproxy["plugin-opts"]["path"] = getUrlArg(pluginopts, "path");
                singleproxy["plugin-opts"]["tls"] = pluginopts.find("tls") != std::string::npos;
                singleproxy["plugin-opts"]["mux"] = pluginopts.find("mux") != std::string::npos;
                if(!scv.is_undef())
                    singleproxy["plugin-opts"]["skip-cert-verify"] = scv.get();
                {
                    std::string name_cert_verify = getUrlArg(pluginopts, "name-cert-verify");
                    if(!name_cert_verify.empty())
                        singleproxy["plugin-opts"]["name-cert-verify"] = name_cert_verify;
                }
                fingerprint = getUrlArg(pluginopts, "fingerprint");
                if(!fingerprint.empty())
                    singleproxy["plugin-opts"]["fingerprint"] = fingerprint;
                if(!x.Fingerprint.empty())
                    singleproxy["plugin-opts"]["fingerprint"] = x.Fingerprint;
                if(!x.ServerName.empty())
                    singleproxy["plugin-opts"]["server_name"] = x.ServerName;
                if(!x.Certificate.empty())
                    singleproxy["plugin-opts"]["certificate"] = x.Certificate;
                if(!x.CertificateKey.empty())
                    singleproxy["plugin-opts"]["private-key"] = x.CertificateKey;
                {
                    std::string certificate = getUrlArg(pluginopts, "certificate");
                    if(!certificate.empty())
                        singleproxy["plugin-opts"]["certificate"] = certificate;
                    std::string private_key = getUrlArg(pluginopts, "private-key");
                    if(!private_key.empty())
                        singleproxy["plugin-opts"]["private-key"] = private_key;
                }
                headers_gost = getUrlArg(pluginopts, "headers");
                if(!headers_gost.empty())
                {
                    string_size pos = 0, next_pos = 0;
                    while((next_pos = headers_gost.find(";", pos)) != std::string::npos)
                    {
                        std::string header = headers_gost.substr(pos, next_pos - pos);
                        string_size sep_pos = header.find("=");
                        if(sep_pos != std::string::npos)
                        {
                            std::string key = header.substr(0, sep_pos);
                            std::string value = header.substr(sep_pos + 1);
                            singleproxy["plugin-opts"]["headers"][key] = value;
                        }
                        pos = next_pos + 1;
                    }
                    std::string header = headers_gost.substr(pos);
                    string_size sep_pos = header.find("=");
                    if(sep_pos != std::string::npos)
                    {
                        std::string key = header.substr(0, sep_pos);
                        std::string value = header.substr(sep_pos + 1);
                        singleproxy["plugin-opts"]["headers"][key] = value;
                    }
                }
                break;
            case "restls"_hash:
                singleproxy["plugin"] = "restls";
                singleproxy["plugin-opts"]["host"] = getUrlArg(pluginopts, "host");
                singleproxy["plugin-opts"]["password"] = getUrlArg(pluginopts, "password");
                {
                    std::string version_hint = getUrlArg(pluginopts, "version-hint");
                    if(!version_hint.empty())
                        singleproxy["plugin-opts"]["version-hint"] = version_hint;
                    std::string restls_script = getUrlArg(pluginopts, "restls-script");
                    if(!restls_script.empty())
                        singleproxy["plugin-opts"]["restls-script"] = restls_script;
                }
                fingerprint = getUrlArg(pluginopts, "fingerprint");
                if(!fingerprint.empty())
                    singleproxy["plugin-opts"]["fingerprint"] = fingerprint;
                if(!x.Fingerprint.empty())
                    singleproxy["plugin-opts"]["fingerprint"] = x.Fingerprint;
                if(!scv.is_undef())
                    singleproxy["plugin-opts"]["skip-cert-verify"] = scv.get();
                {
                    std::string name_cert_verify = getUrlArg(pluginopts, "name-cert-verify");
                    if(!name_cert_verify.empty())
                        singleproxy["plugin-opts"]["name-cert-verify"] = name_cert_verify;
                }
                {
                    std::string force_tls12 = getUrlArg(pluginopts, "force-tls12");
                    if(!force_tls12.empty())
                        singleproxy["plugin-opts"]["force-tls12"] = force_tls12 != "false" && force_tls12 != "0";
                }
                break;
            case "jls"_hash:
                singleproxy["plugin"] = "jls";
                singleproxy["plugin-opts"]["host"] = getUrlArg(pluginopts, "host");
                singleproxy["plugin-opts"]["username"] = getUrlArg(pluginopts, "username");
                singleproxy["plugin-opts"]["password"] = getUrlArg(pluginopts, "password");
                {
                    std::string alpn_str = getUrlArg(pluginopts, "alpn");
                    if(!alpn_str.empty())
                    {
                        auto alpn_items = split(alpn_str, ",");
                        for(const auto &item : alpn_items)
                            singleproxy["plugin-opts"]["alpn"].push_back(item);
                    }
                }
                break;
            case "kcptun"_hash:
                singleproxy["plugin"] = "kcptun";
                if(!x.KCPKey.empty())
                    singleproxy["plugin-opts"]["key"] = x.KCPKey;
                if(!x.KCPCrypt.empty())
                    singleproxy["plugin-opts"]["crypt"] = x.KCPCrypt;
                if(!x.KCPMode.empty())
                    singleproxy["plugin-opts"]["mode"] = x.KCPMode;
                if(x.KCPConn > 0)
                    singleproxy["plugin-opts"]["conn"] = x.KCPConn;
                if(x.KCPAutoExpire > 0)
                    singleproxy["plugin-opts"]["autoexpire"] = x.KCPAutoExpire;
                if(x.KCPScavengeTTL > 0)
                    singleproxy["plugin-opts"]["scavengettl"] = x.KCPScavengeTTL;
                if(x.KCPMtu > 0)
                    singleproxy["plugin-opts"]["mtu"] = x.KCPMtu;
                if(x.KCPRateLimit > 0)
                    singleproxy["plugin-opts"]["ratelimit"] = x.KCPRateLimit;
                if(x.KCPSndWnd > 0)
                    singleproxy["plugin-opts"]["sndwnd"] = x.KCPSndWnd;
                if(x.KCPRcvWnd > 0)
                    singleproxy["plugin-opts"]["rcvwnd"] = x.KCPRcvWnd;
                if(x.KCPDataShard > 0)
                    singleproxy["plugin-opts"]["datashard"] = x.KCPDataShard;
                if(x.KCPParityShard > 0)
                    singleproxy["plugin-opts"]["parityshard"] = x.KCPParityShard;
                if(x.KCPDSCP > 0)
                    singleproxy["plugin-opts"]["dscp"] = x.KCPDSCP;
                if(x.KCPNoComp)
                    singleproxy["plugin-opts"]["nocomp"] = x.KCPNoComp;
                if(x.KCPAckNoDelay)
                    singleproxy["plugin-opts"]["acknodelay"] = x.KCPAckNoDelay;
                if(x.KCPNodelay > 0)
                    singleproxy["plugin-opts"]["nodelay"] = x.KCPNodelay;
                if(x.KCPInterval > 0)
                    singleproxy["plugin-opts"]["interval"] = x.KCPInterval;
                if(x.KCPResend > 0)
                    singleproxy["plugin-opts"]["resend"] = x.KCPResend;
                if(x.KCPSockbuf > 0)
                    singleproxy["plugin-opts"]["sockbuf"] = x.KCPSockbuf;
                if(x.KCPSmuxver > 0)
                    singleproxy["plugin-opts"]["smuxver"] = x.KCPSmuxver;
                if(x.KCPSmuxbuf > 0)
                    singleproxy["plugin-opts"]["smuxbuf"] = x.KCPSmuxbuf;
                if(x.KCPFramesize > 0)
                    singleproxy["plugin-opts"]["framesize"] = x.KCPFramesize;
                if(x.KCPStreambuf > 0)
                    singleproxy["plugin-opts"]["streambuf"] = x.KCPStreambuf;
                if(x.KCPKeepalive > 0)
                    singleproxy["plugin-opts"]["keepalive"] = x.KCPKeepalive;
                break;
            }
            if(x.Plugin != "v2ray-plugin" && x.Plugin != "shadow-tls" && x.Plugin != "gost-plugin" && x.Plugin != "restls" && x.Plugin != "kcptun")
            {
                if(x.TLSSecure)
                    singleproxy["tls"] = true;
            }
            if(!scv.is_undef() && x.Plugin != "v2ray-plugin" && x.Plugin != "shadow-tls" && x.Plugin != "gost-plugin" && x.Plugin != "restls" && x.Plugin != "kcptun")
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.Fingerprint.empty() && x.Plugin != "v2ray-plugin" && x.Plugin != "shadow-tls" && x.Plugin != "gost-plugin" && x.Plugin != "restls" && x.Plugin != "kcptun")
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.ClientFingerprint.empty() && x.Plugin != "v2ray-plugin" && x.Plugin != "gost-plugin")
                singleproxy["client-fingerprint"] = x.ClientFingerprint;
            if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.UDPoverTCP.is_undef() && x.UDPoverTCP.get())
                singleproxy["udp-over-tcp"] = x.UDPoverTCP.get();
            if(x.UDPOverTCPVersion > 0)
                singleproxy["udp-over-tcp-version"] = x.UDPOverTCPVersion;
            if(!x.SmuxEnabled.is_undef())
                smuxNode["enabled"] = x.SmuxEnabled.get();
            if(!x.SmuxProtocol.empty())
                smuxNode["protocol"] = x.SmuxProtocol;
            if(x.SmuxMaxConnections > 0)
                smuxNode["max-connections"] = x.SmuxMaxConnections;
            if(x.SmuxMinStreams > 0)
                smuxNode["min-streams"] = x.SmuxMinStreams;
            if(x.SmuxMaxStreams > 0)
                smuxNode["max-streams"] = x.SmuxMaxStreams;
            if(!x.SmuxPadding.is_undef())
                smuxNode["padding"] = x.SmuxPadding.get();
            if(!x.SmuxStatistic.is_undef())
                smuxNode["statistic"] = x.SmuxStatistic.get();
            if(!x.SmuxOnlyTcp.is_undef())
                smuxNode["only-tcp"] = x.SmuxOnlyTcp.get();
            if(!smuxNode.IsNull())
                singleproxy["smux"] = smuxNode;
            break;
        case ProxyType::VMess:
            singleproxy["type"] = "vmess";
            singleproxy["uuid"] = x.UserId;
            singleproxy["alterId"] = x.AlterId;
            singleproxy["cipher"] = x.EncryptMethod;
            if(!x.TLSStr.empty())
                singleproxy["tls"] = x.TLSSecure;
            if(!x.AllowInsecure.is_undef())
                singleproxy["skip-cert-verify"] = x.AllowInsecure.get();
            else if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.ServerName.empty())
                singleproxy["servername"] = x.ServerName;
            if(!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.ClientFingerprint.empty())
                singleproxy["client-fingerprint"] = x.ClientFingerprint;
            else if(x.Flow == "xtls-rprx-vision")
                singleproxy["client-fingerprint"] = "chrome";
            if(!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!x.TCPFastOpen.is_undef())
                singleproxy["tfo"] = x.TCPFastOpen.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            if(!x.AuthenticatedLength.is_undef())
                singleproxy["authenticated-length"] = x.AuthenticatedLength.get();
            if(!x.GlobalPadding.is_undef())
                singleproxy["global-padding"] = x.GlobalPadding.get();
            if(!x.PacketEncoding.empty())
                singleproxy["packet-encoding"] = x.PacketEncoding;
            if(!x.PacketAddr.is_undef())
                singleproxy["packet-addr"] = x.PacketAddr.get();
            if(!x.XUDP.is_undef())
                singleproxy["xudp"] = x.XUDP.get();
            if(!x.AlpnList.empty())
            {
                for(auto &item : x.AlpnList)
                    singleproxy["alpn"].push_back(item);
            }
            else if(!x.Alpn.empty())
                singleproxy["alpn"].push_back(x.Alpn);
            if(!x.PublicKey.empty())
            {
                singleproxy["reality-opts"]["public-key"] = x.PublicKey;
                singleproxy["reality-opts"]["short-id"] = x.ShortID;
                if(!x.ServerName.empty())
                    singleproxy["reality-opts"]["servername"] = x.ServerName;
                else if(!x.SNI.empty())
                    singleproxy["reality-opts"]["servername"] = x.SNI;
                if(!x.SpiderX.empty())
                    singleproxy["reality-opts"]["spiderX"] = x.SpiderX;
                if(!x.SupportX25519Mlkem768.is_undef())
                    singleproxy["reality-opts"]["support-x25519mlkem768"] = x.SupportX25519Mlkem768.get();
            }
            if(!x.TLSMirrorPrimaryKey.empty())
            {
                singleproxy["tlsmirror-opts"]["primary-key"] = x.TLSMirrorPrimaryKey;
                if(!x.TLSMirrorExplicitNonceCipherSuites.empty())
                {
                    for(const auto &cs : x.TLSMirrorExplicitNonceCipherSuites)
                        singleproxy["tlsmirror-opts"]["explicit-nonce-ciphersuites"].push_back(cs);
                }
                if(x.TLSMirrorDeferBaseNs > 0 || x.TLSMirrorDeferRandomNs > 0)
                {
                    if(x.TLSMirrorDeferBaseNs > 0)
                        singleproxy["tlsmirror-opts"]["defer-instance-derived-write-time"]["base-nanoseconds"] = x.TLSMirrorDeferBaseNs;
                    if(x.TLSMirrorDeferRandomNs > 0)
                        singleproxy["tlsmirror-opts"]["defer-instance-derived-write-time"]["uniform-random-multiplier-nanoseconds"] = x.TLSMirrorDeferRandomNs;
                }
                if(!x.TLSMirrorTransportPadding.is_undef())
                    singleproxy["tlsmirror-opts"]["transport-layer-padding"]["enabled"] = x.TLSMirrorTransportPadding.get();
                if(!x.TLSMirrorConnectionEnrolment.empty())
                    singleproxy["tlsmirror-opts"]["connection-enrolment"] = YAML::Load(x.TLSMirrorConnectionEnrolment);
                if(!x.TLSMirrorEmbeddedTrafficGenerator.empty())
                    singleproxy["tlsmirror-opts"]["embedded-traffic-generator"] = YAML::Load(x.TLSMirrorEmbeddedTrafficGenerator);
                if(!x.TLSMirrorSequenceWatermarking.is_undef())
                    singleproxy["tlsmirror-opts"]["sequence-watermarking-enabled"] = x.TLSMirrorSequenceWatermarking.get();
            }
            switch(hash_(x.TransferProtocol))
            {
            case "tcp"_hash:
                break;
            case "ws"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(ext.clash_new_field_name)
                {
                    if(!x.WsPath.empty())
                        singleproxy["ws-opts"]["path"] = x.WsPath;
                    else
                        singleproxy["ws-opts"]["path"] = x.Path;
                    applyEncodedHeaders(x.WsHeadersMap, singleproxy["ws-opts"]["headers"]);
                    if(!x.WsHeaders.empty())
                        singleproxy["ws-opts"]["headers"]["Host"] = x.WsHeaders;
                    else if(!x.Host.empty())
                        singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
                    if(!x.Edge.empty())
                        singleproxy["ws-opts"]["headers"]["Edge"] = x.Edge;
                    if(!x.WsEarlyDataHeaderName.empty())
                        singleproxy["ws-opts"]["early-data-header-name"] = x.WsEarlyDataHeaderName;
                    if(x.WsMaxEarlyData > 0)
                        singleproxy["ws-opts"]["max-early-data"] = x.WsMaxEarlyData;
                    if(!x.V2rayHttpUpgrade.is_undef())
                        singleproxy["ws-opts"]["v2ray-http-upgrade"] = x.V2rayHttpUpgrade.get();
                    if(!x.V2rayHttpUpgradeFastOpen.is_undef())
                        singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"] = x.V2rayHttpUpgradeFastOpen.get();
                }
                else
                {
                    singleproxy["ws-path"] = x.Path;
                    if(!x.WsHeaders.empty())
                        singleproxy["ws-headers"]["Host"] = x.WsHeaders;
                    else if(!x.Host.empty())
                        singleproxy["ws-headers"]["Host"] = x.Host;
                    if(!x.Edge.empty())
                        singleproxy["ws-headers"]["Edge"] = x.Edge;
                }
                if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
                {
                    if(!x.EchEnable.is_undef())
                        singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                    if(!x.EchConfig.empty())
                        singleproxy["ech-opts"]["config"] = x.EchConfig;
                    if(!x.EchQueryServerName.empty())
                        singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
                }
                break;
            case "http"_hash:
                singleproxy["network"] = x.TransferProtocol;
                singleproxy["http-opts"]["method"] = x.HTTPOptsMethod.empty() ? "GET" : x.HTTPOptsMethod;
                if(!x.HTTPOptsPaths.empty())
                {
                    for(const auto &item : x.HTTPOptsPaths)
                        singleproxy["http-opts"]["path"].push_back(item);
                }
                else
                {
                    singleproxy["http-opts"]["path"].push_back(x.Path);
                }
                applyEncodedHeadersMultiValue(x.HTTPOptsHeaders, singleproxy["http-opts"]["headers"]);
                if(!x.Host.empty())
                    singleproxy["http-opts"]["headers"]["Host"].push_back(x.Host);
                if(!x.Edge.empty())
                    singleproxy["http-opts"]["headers"]["Edge"].push_back(x.Edge);
                if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
                {
                    if(!x.EchEnable.is_undef())
                        singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                    if(!x.EchConfig.empty())
                        singleproxy["ech-opts"]["config"] = x.EchConfig;
                    if(!x.EchQueryServerName.empty())
                        singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
                }
                break;
            case "h2"_hash:
                singleproxy["network"] = x.TransferProtocol;
                singleproxy["h2-opts"]["path"] = x.Path;
                if(!x.H2Hosts.empty())
                {
                    for(const auto &item : x.H2Hosts)
                        singleproxy["h2-opts"]["host"].push_back(item);
                }
                else if(!x.Host.empty())
                    singleproxy["h2-opts"]["host"].push_back(x.Host);
                if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
                {
                    if(!x.EchEnable.is_undef())
                        singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                    if(!x.EchConfig.empty())
                        singleproxy["ech-opts"]["config"] = x.EchConfig;
                    if(!x.EchQueryServerName.empty())
                        singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
                }
                break;
            case "grpc"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(!x.ServerName.empty())
                    singleproxy["servername"] = x.ServerName;
                else if(!x.Host.empty())
                    singleproxy["servername"] = x.Host;
                if(!x.GrpcServiceName.empty())
                    singleproxy["grpc-opts"]["grpc-service-name"] = x.GrpcServiceName;
                else
                    singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
                if(!x.GrpcUserAgent.empty())
                    singleproxy["grpc-opts"]["grpc-user-agent"] = x.GrpcUserAgent;
                if(x.GrpcPingInterval > 0)
                    singleproxy["grpc-opts"]["ping-interval"] = (int)x.GrpcPingInterval;
                if(x.GrpcMaxConnections > 0)
                    singleproxy["grpc-opts"]["max-connections"] = (int)x.GrpcMaxConnections;
                if(x.GrpcMinStreams > 0)
                    singleproxy["grpc-opts"]["min-streams"] = (int)x.GrpcMinStreams;
                if(x.GrpcMaxStreams > 0)
                    singleproxy["grpc-opts"]["max-streams"] = (int)x.GrpcMaxStreams;
                if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
                {
                    if(!x.EchEnable.is_undef())
                        singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                    if(!x.EchConfig.empty())
                        singleproxy["ech-opts"]["config"] = x.EchConfig;
                    if(!x.EchQueryServerName.empty())
                        singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
                }
                break;
            case "quic"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(!x.QUICSecure.empty())
                    singleproxy["quic-opts"]["security"] = x.QUICSecure;
                else if(!x.Host.empty())
                    singleproxy["quic-opts"]["security"] = x.Host;
                if(!x.QUICSecret.empty())
                    singleproxy["quic-opts"]["key"] = x.QUICSecret;
                else if(!x.Path.empty())
                    singleproxy["quic-opts"]["key"] = x.Path;
                break;
            case "mkcp"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(x.MKCPMtu > 0) singleproxy["mkcp-opts"]["mtu"] = x.MKCPMtu;
                if(x.MKCPTTI > 0) singleproxy["mkcp-opts"]["tti"] = x.MKCPTTI;
                if(x.MKCPUplinkCapacity > 0) singleproxy["mkcp-opts"]["uplink-capacity"] = x.MKCPUplinkCapacity;
                if(x.MKCPDownlinkCapacity > 0) singleproxy["mkcp-opts"]["downlink-capacity"] = x.MKCPDownlinkCapacity;
                if(x.MKCPCongestion) singleproxy["mkcp-opts"]["congestion"] = x.MKCPCongestion;
                if(x.MKCPWriteBuffer > 0) singleproxy["mkcp-opts"]["write-buffer"] = x.MKCPWriteBuffer;
                if(x.MKCPReadBuffer > 0) singleproxy["mkcp-opts"]["read-buffer"] = x.MKCPReadBuffer;
                if(!x.MKCPSeed.empty()) singleproxy["mkcp-opts"]["seed"] = x.MKCPSeed;
                if(!x.MKCPHeader.empty()) singleproxy["mkcp-opts"]["header"] = x.MKCPHeader;
                break;
            case "mekya"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(!x.MekyaURL.empty()) singleproxy["mekya-opts"]["url"] = x.MekyaURL;
                if(x.MekyaMaxWriteDelay > 0) singleproxy["mekya-opts"]["max-write-delay"] = x.MekyaMaxWriteDelay;
                if(x.MekyaMaxRequestSize > 0) singleproxy["mekya-opts"]["max-request-size"] = x.MekyaMaxRequestSize;
                if(x.MekyaPollingIntervalInitial > 0) singleproxy["mekya-opts"]["polling-interval-initial"] = x.MekyaPollingIntervalInitial;
                if(x.MekyaH2PoolSize > 0) singleproxy["mekya-opts"]["h2-pool-size"] = x.MekyaH2PoolSize;
                if(x.MekyaMKCPMtu > 0) singleproxy["mekya-opts"]["kcp"]["mtu"] = x.MekyaMKCPMtu;
                if(x.MekyaMKCPTTI > 0) singleproxy["mekya-opts"]["kcp"]["tti"] = x.MekyaMKCPTTI;
                if(x.MekyaMKCPUplinkCapacity > 0) singleproxy["mekya-opts"]["kcp"]["uplink-capacity"] = x.MekyaMKCPUplinkCapacity;
                if(x.MekyaMKCPDownlinkCapacity > 0) singleproxy["mekya-opts"]["kcp"]["downlink-capacity"] = x.MekyaMKCPDownlinkCapacity;
                if(x.MekyaMKCPCongestion) singleproxy["mekya-opts"]["kcp"]["congestion"] = x.MekyaMKCPCongestion;
                if(x.MekyaMKCPWriteBuffer > 0) singleproxy["mekya-opts"]["kcp"]["write-buffer"] = x.MekyaMKCPWriteBuffer;
                if(x.MekyaMKCPReadBuffer > 0) singleproxy["mekya-opts"]["kcp"]["read-buffer"] = x.MekyaMKCPReadBuffer;
                if(!x.MekyaMKCPSeed.empty()) singleproxy["mekya-opts"]["kcp"]["seed"] = x.MekyaMKCPSeed;
                if(!x.MekyaMKCPHeader.empty()) singleproxy["mekya-opts"]["kcp"]["header"] = x.MekyaMKCPHeader;
                break;
            case "xhttp"_hash:
                singleproxy["network"] = x.TransferProtocol;
                applyClashXhttpOptions(singleproxy, x);
                break;
            default:
                continue;
            }
            if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
            {
                if(!x.EchEnable.is_undef())
                    singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                if(!x.EchConfig.empty())
                    singleproxy["ech-opts"]["config"] = x.EchConfig;
                if(!x.EchQueryServerName.empty())
                    singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
            }
            if(!x.ObfsPassword.empty() || x.ObfsVersion > 0)
            {
                if(x.ObfsVersion > 0)
                {
                    singleproxy["shadow-tls-opts"]["password"] = x.ObfsPassword;
                    singleproxy["shadow-tls-opts"]["version"] = x.ObfsVersion;
                }
                else if(!x.ObfsVersionHint.empty() || !x.ObfsRestlsScript.empty())
                {
                    singleproxy["restls-opts"]["password"] = x.ObfsPassword;
                    if(!x.ObfsVersionHint.empty())
                        singleproxy["restls-opts"]["version-hint"] = x.ObfsVersionHint;
                    if(!x.ObfsRestlsScript.empty())
                        singleproxy["restls-opts"]["restls-script"] = x.ObfsRestlsScript;
                }
                else if(!x.ObfsUsername.empty())
                {
                    singleproxy["jls-opts"]["username"] = x.ObfsUsername;
                    singleproxy["jls-opts"]["password"] = x.ObfsPassword;
                }
            }
            break;
        case ProxyType::ShadowsocksR:
            //ignoring all nodes with unsupported obfs, protocols and encryption
            if(ext.filter_deprecated)
            {
                if(!clashR && std::find(clash_ssr_ciphers.cbegin(), clash_ssr_ciphers.cend(), x.EncryptMethod) == clash_ssr_ciphers.cend())
                    continue;
                if(std::find(clashr_protocols.cbegin(), clashr_protocols.cend(), x.Protocol) == clashr_protocols.cend())
                    continue;
                if(std::find(clashr_obfs.cbegin(), clashr_obfs.cend(), x.OBFS) == clashr_obfs.cend())
                    continue;
            }

            singleproxy["type"] = "ssr";
            singleproxy["cipher"] = x.EncryptMethod == "none" ? "dummy" : x.EncryptMethod;
            singleproxy["password"] = x.Password;
            if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
                singleproxy["password"].SetTag("str");
            singleproxy["protocol"] = x.Protocol;
            singleproxy["obfs"] = x.OBFS;
            if(clashR)
            {
                singleproxy["protocolparam"] = x.ProtocolParam;
                singleproxy["obfsparam"] = x.OBFSParam;
            }
            else
            {
                singleproxy["protocol-param"] = x.ProtocolParam;
                singleproxy["obfs-param"] = x.OBFSParam;
            }
            if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        case ProxyType::SOCKS5:
            singleproxy["type"] = "socks5";
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
            {
                singleproxy["password"] = x.Password;
                if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit))
                    singleproxy["password"].SetTag("str");
            }
            if(x.TLSSecure)
                singleproxy["tls"] = x.TLSSecure;
            if(!x.AllowInsecure.is_undef())
                singleproxy["skip-cert-verify"] = x.AllowInsecure.get();
            else if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.ClientFingerprint.empty())
                singleproxy["client-fingerprint"] = x.ClientFingerprint;
            if(!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.UDPoverTCP.is_undef() && x.UDPoverTCP.get())
                singleproxy["udp-over-tcp"] = x.UDPoverTCP.get();
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            break;
        case ProxyType::HTTP:
        case ProxyType::HTTPS:
            singleproxy["type"] = "http";
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
            {
                singleproxy["password"] = x.Password;
                if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit))
                    singleproxy["password"].SetTag("str");
            }
            singleproxy["tls"] = x.TLSSecure;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            else if(!x.ServerName.empty())
                singleproxy["sni"] = x.ServerName;
            if(!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.ClientFingerprint.empty())
               singleproxy["client-fingerprint"] = x.ClientFingerprint;
            if(!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            applyEncodedHeaders(x.HTTPHeaders, singleproxy["headers"]);
            break;
        case ProxyType::Trojan:
            singleproxy["type"] = "trojan";
            singleproxy["password"] = x.Password;
            if(!x.ServerName.empty())
                singleproxy["sni"] = x.ServerName;
            else if(!x.Host.empty())
                singleproxy["sni"] = x.Host;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            else if(!x.AllowInsecure.is_undef())
                singleproxy["skip-cert-verify"] = x.AllowInsecure.get();
            if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
                singleproxy["password"].SetTag("str");
            if(!x.AlpnList.empty())
            {
                for(auto &item : x.AlpnList)
                    singleproxy["alpn"].push_back(item);
            }
            else if(!x.Alpn.empty())
                singleproxy["alpn"].push_back(x.Alpn);
            if(!x.PublicKey.empty())
            {
                singleproxy["reality-opts"]["public-key"] = x.PublicKey;
                singleproxy["reality-opts"]["short-id"] = x.ShortID;
                if(!x.ServerName.empty())
                    singleproxy["reality-opts"]["servername"] = x.ServerName;
                else if(!x.SNI.empty())
                    singleproxy["reality-opts"]["servername"] = x.SNI;
                if(!x.SpiderX.empty())
                    singleproxy["reality-opts"]["spiderX"] = x.SpiderX;
                if(!x.SupportX25519Mlkem768.is_undef())
                    singleproxy["reality-opts"]["support-x25519mlkem768"] = x.SupportX25519Mlkem768.get();
            }
            if(!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.ClientFingerprint.empty())
                singleproxy["client-fingerprint"] = x.ClientFingerprint;
            if(!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
            {
                if(!x.EchEnable.is_undef())
                    singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                else
                    singleproxy["ech-opts"]["enable"] = true;
                if(!x.EchConfig.empty())
                    singleproxy["ech-opts"]["config"] = x.EchConfig;
                if(!x.EchQueryServerName.empty())
                    singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
            }
            if(!x.Flow.empty())
                singleproxy["flow"] = x.Flow;
            if(!x.FlowShow.is_undef())
                singleproxy["flow-show"] = x.FlowShow.get();
            if(x.TrojanSSOpts == true || !x.TrojanSSMethod.empty() || !x.TrojanSSPassword.empty())
            {
                singleproxy["ss-opts"]["enabled"] = x.TrojanSSOpts;
                if(!x.TrojanSSMethod.empty())
                    singleproxy["ss-opts"]["method"] = x.TrojanSSMethod;
                if(!x.TrojanSSPassword.empty())
                    singleproxy["ss-opts"]["password"] = x.TrojanSSPassword;
            }
            if(x.Flow == "xtls-rprx-vision")
            {
                if(singleproxy["client-fingerprint"].IsNull())
                {
                    if(!x.ClientFingerprint.empty())
                        singleproxy["client-fingerprint"] = x.ClientFingerprint;
                    else if(!x.Fingerprint.empty())
                        singleproxy["client-fingerprint"] = x.Fingerprint;
                    else
                        singleproxy["client-fingerprint"] = "chrome";
                }
                if(x.TransferProtocol.empty() || x.TransferProtocol == "tcp")
                    singleproxy["tls"] = true;
            }
            switch(hash_(x.TransferProtocol))
            {
            case "tcp"_hash:
                break;
            case "grpc"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(!x.Path.empty())
                    singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
                if(!x.GrpcServiceName.empty())
                        singleproxy["grpc-opts"]["grpc-service-name"] = x.GrpcServiceName;
                if(!x.GrpcUserAgent.empty())
                    singleproxy["grpc-opts"]["grpc-user-agent"] = x.GrpcUserAgent;
                if(x.GrpcPingInterval > 0)
                    singleproxy["grpc-opts"]["ping-interval"] = (int)x.GrpcPingInterval;
                if(x.GrpcMaxConnections > 0)
                    singleproxy["grpc-opts"]["max-connections"] = (int)x.GrpcMaxConnections;
                if(x.GrpcMinStreams > 0)
                    singleproxy["grpc-opts"]["min-streams"] = (int)x.GrpcMinStreams;
                if(x.GrpcMaxStreams > 0)
                    singleproxy["grpc-opts"]["max-streams"] = (int)x.GrpcMaxStreams;
                break;
            case "ws"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(x.TLSSecure)
                    singleproxy["tls"] = true;
                if(!x.WsPath.empty())
                    singleproxy["ws-opts"]["path"] = x.WsPath;
                else if(!x.Path.empty())
                    singleproxy["ws-opts"]["path"] = x.Path;
                applyEncodedHeaders(x.WsHeadersMap, singleproxy["ws-opts"]["headers"]);
                if(!x.WsHeaders.empty())
                    singleproxy["ws-opts"]["headers"]["Host"] = x.WsHeaders;
                else if(!x.Host.empty())
                    singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
                if(!x.Edge.empty())
                    singleproxy["ws-opts"]["headers"]["Edge"] = x.Edge;
                if(!x.WsEarlyDataHeaderName.empty())
                    singleproxy["ws-opts"]["early-data-header-name"] = x.WsEarlyDataHeaderName;
                if(x.WsMaxEarlyData > 0)
                    singleproxy["ws-opts"]["max-early-data"] = x.WsMaxEarlyData;
                if(!x.V2rayHttpUpgrade.is_undef())
                    singleproxy["ws-opts"]["v2ray-http-upgrade"] = x.V2rayHttpUpgrade.get();
                if(!x.V2rayHttpUpgradeFastOpen.is_undef())
                    singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"] = x.V2rayHttpUpgradeFastOpen.get();
                break;
            case "xhttp"_hash:
                singleproxy["network"] = x.TransferProtocol;
                applyClashXhttpOptions(singleproxy, x);
                break;
            }
            if(!x.TCPFastOpen.is_undef())
                singleproxy["tfo"] = x.TCPFastOpen.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!x.ObfsPassword.empty() || x.ObfsVersion > 0)
            {
                if(x.ObfsVersion > 0)
                {
                    singleproxy["shadow-tls-opts"]["password"] = x.ObfsPassword;
                    singleproxy["shadow-tls-opts"]["version"] = x.ObfsVersion;
                }
                else if(!x.ObfsVersionHint.empty() || !x.ObfsRestlsScript.empty())
                {
                    singleproxy["restls-opts"]["password"] = x.ObfsPassword;
                    if(!x.ObfsVersionHint.empty())
                        singleproxy["restls-opts"]["version-hint"] = x.ObfsVersionHint;
                    if(!x.ObfsRestlsScript.empty())
                        singleproxy["restls-opts"]["restls-script"] = x.ObfsRestlsScript;
                }
                else if(!x.ObfsUsername.empty())
                {
                    singleproxy["jls-opts"]["username"] = x.ObfsUsername;
                    singleproxy["jls-opts"]["password"] = x.ObfsPassword;
                }
            }
            break;
        case ProxyType::Snell:
            singleproxy["type"] = "snell";
            singleproxy["psk"] = x.Password;
            if(x.SnellVersion != 0)
                singleproxy["version"] = x.SnellVersion;
            // v6 replaced the simple-obfs layer with PSK-derived traffic shaping; shadow-tls/restls/jls still wrap it
            if(!x.OBFS.empty() && !(x.SnellVersion == 6 && (x.OBFS == "http" || x.OBFS == "tls")))
            {
                singleproxy["obfs-opts"]["mode"] = x.OBFS;
                if(!x.Host.empty())
                    singleproxy["obfs-opts"]["host"] = x.Host;
                if(!x.ObfsPassword.empty())
                    singleproxy["obfs-opts"]["password"] = x.ObfsPassword;
                if(x.ObfsVersion > 0)
                    singleproxy["obfs-opts"]["version"] = x.ObfsVersion;
                if(!x.ObfsAlpn.empty())
                {
                    for(const auto &a : x.ObfsAlpn)
                        singleproxy["obfs-opts"]["alpn"].push_back(a);
                }
                if(!x.ObfsFingerprint.empty())
                    singleproxy["obfs-opts"]["fingerprint"] = x.ObfsFingerprint;
                if(!x.ObfsCertificate.empty())
                    singleproxy["obfs-opts"]["certificate"] = x.ObfsCertificate;
                if(!x.ObfsPrivateKey.empty())
                    singleproxy["obfs-opts"]["private-key"] = x.ObfsPrivateKey;
                if(!x.ObfsSkipCertVerify.is_undef())
                    singleproxy["obfs-opts"]["skip-cert-verify"] = x.ObfsSkipCertVerify.get();
                if(!x.ObfsNameCertVerify.empty())
                    singleproxy["obfs-opts"]["name-cert-verify"] = x.ObfsNameCertVerify;
                if(!x.ObfsVersionHint.empty())
                    singleproxy["obfs-opts"]["version-hint"] = x.ObfsVersionHint;
                if(!x.ObfsRestlsScript.empty())
                    singleproxy["obfs-opts"]["restls-script"] = x.ObfsRestlsScript;
                if(!x.ObfsForceTls12.is_undef())
                    singleproxy["obfs-opts"]["force-tls12"] = x.ObfsForceTls12.get();
                if(!x.ObfsUsername.empty())
                    singleproxy["obfs-opts"]["username"] = x.ObfsUsername;
            }
            if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
                singleproxy["psk"].SetTag("str");
            if(!x.ClientFingerprint.empty())
                singleproxy["client-fingerprint"] = x.ClientFingerprint;
            if(x.SnellVersion >= 3)
            {
                if(!x.UDP.is_undef())
                    singleproxy["udp"] = x.UDP.get();
                else if(!udp.is_undef())
                    singleproxy["udp"] = udp.get();
            }
            if(x.SnellVersion >= 4 && !x.Reuse.is_undef())
                singleproxy["reuse"] = x.Reuse.get();
            if(x.SnellVersion == 6)
            {
                if(!x.SnellMode.empty())
                    singleproxy["mode"] = x.SnellMode;
                if(!x.SnellUserKey.empty())
                    singleproxy["userkey"] = x.SnellUserKey;
            }
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        case ProxyType::WireGuard:
            singleproxy["type"] = "wireguard";
            singleproxy["public-key"] = x.PublicKey;
            singleproxy["private-key"] = x.PrivateKey;
            singleproxy["ip"] = x.SelfIP;
            if(!x.SelfIPv6.empty())
                singleproxy["ipv6"] = x.SelfIPv6;
            if(!x.PreSharedKey.empty())
            {
                singleproxy["pre-shared-key"] = x.PreSharedKey;
                singleproxy["preshared-key"] = x.PreSharedKey;
            }
            if(!x.DnsServers.empty())
                singleproxy["dns"] = x.DnsServers;
            if(x.Mtu > 0)
                singleproxy["mtu"] = x.Mtu;
            if(!x.AllowedIPs.empty())
                singleproxy["allowed-ips"] = x.AllowedIPs;
            if(x.KeepAlive > 0)
                singleproxy["persistent-keepalive"] = x.KeepAlive;
            if(!x.Reserved.empty())
            {
                for(auto &item : x.Reserved)
                    singleproxy["reserved"].push_back(item);
            }
            if(!x.Peers.empty())
            {
                for(auto &item : x.Peers)
                    singleproxy["peers"].push_back(item);
            }
            if(!x.DialerProxy.empty())
                singleproxy["dialer-proxy"] = x.DialerProxy;
            if(!x.RemoteDnsResolve.is_undef())
                singleproxy["remote-dns-resolve"] = x.RemoteDnsResolve.get();
            if(x.Workers > 0)
                singleproxy["workers"] = x.Workers;
            if(x.RefreshServerIPInterval > 0)
                singleproxy["refresh-server-ip-interval"] = x.RefreshServerIPInterval;
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.IPStackMode.empty() || !x.IPStackCongestionController.empty())
            {
                YAML::Node ipstack;
                if(!x.IPStackMode.empty())
                    ipstack["mode"] = x.IPStackMode;
                if(!x.IPStackCongestionController.empty())
                    ipstack["congestion-controller"] = x.IPStackCongestionController;
                singleproxy["ip-stack"] = ipstack;
            }
            if(!x.AmneziaJC.empty() && !x.AmneziaJMin.empty() && !x.AmneziaJMax.empty())
            {
                if(!x.AmneziaVersion.empty())
                    singleproxy["amnezia-wg-option"]["version"] = to_int(x.AmneziaVersion);
                singleproxy["amnezia-wg-option"]["jc"] = to_int(x.AmneziaJC);
                singleproxy["amnezia-wg-option"]["jmin"] = to_int(x.AmneziaJMin);
                singleproxy["amnezia-wg-option"]["jmax"] = to_int(x.AmneziaJMax);
                singleproxy["amnezia-wg-option"]["s1"] = to_int(x.AmneziaS1);
                singleproxy["amnezia-wg-option"]["s2"] = to_int(x.AmneziaS2);
                if(!x.AmneziaS3.empty())
                    singleproxy["amnezia-wg-option"]["s3"] = to_int(x.AmneziaS3);
                if(!x.AmneziaS4.empty())
                    singleproxy["amnezia-wg-option"]["s4"] = to_int(x.AmneziaS4);
                if(!x.AmneziaH1.empty())
                    singleproxy["amnezia-wg-option"]["h1"] = x.AmneziaH1;
                if(!x.AmneziaH2.empty())
                    singleproxy["amnezia-wg-option"]["h2"] = x.AmneziaH2;
                if(!x.AmneziaH3.empty())
                    singleproxy["amnezia-wg-option"]["h3"] = x.AmneziaH3;
                if(!x.AmneziaH4.empty())
                    singleproxy["amnezia-wg-option"]["h4"] = x.AmneziaH4;
                if(!x.AmneziaI1.empty())
                    singleproxy["amnezia-wg-option"]["i1"] = x.AmneziaI1;
                if(!x.AmneziaI2.empty())
                    singleproxy["amnezia-wg-option"]["i2"] = x.AmneziaI2;
                if(!x.AmneziaI3.empty())
                    singleproxy["amnezia-wg-option"]["i3"] = x.AmneziaI3;
                if(!x.AmneziaI4.empty())
                    singleproxy["amnezia-wg-option"]["i4"] = x.AmneziaI4;
                if(!x.AmneziaI5.empty())
                    singleproxy["amnezia-wg-option"]["i5"] = x.AmneziaI5;
                if(!x.AmneziaHeaderProtectionKey.empty())
                    singleproxy["amnezia-wg-option"]["header-protection-key"] = x.AmneziaHeaderProtectionKey;
                if(!x.AmneziaContentPaddingAddition.empty())
                    singleproxy["amnezia-wg-option"]["content-padding-addition"] = x.AmneziaContentPaddingAddition;
                if(!x.AmneziaRekeyAfterTime.empty())
                    singleproxy["amnezia-wg-option"]["rekey-after-time"] = x.AmneziaRekeyAfterTime;
                if(!x.AmneziaRekeyTimeout.empty())
                    singleproxy["amnezia-wg-option"]["rekey-timeout"] = x.AmneziaRekeyTimeout;
                if(!x.AmneziaRejectAfterTime.empty())
                    singleproxy["amnezia-wg-option"]["reject-after-time"] = x.AmneziaRejectAfterTime;
                if(!x.AmneziaKeepaliveTimeout.empty())
                    singleproxy["amnezia-wg-option"]["keepalive-timeout"] = x.AmneziaKeepaliveTimeout;
                if(!x.AmneziaMaxHandshakeAttempts.empty())
                    singleproxy["amnezia-wg-option"]["max-handshake-attempts"] = x.AmneziaMaxHandshakeAttempts;
                if(!x.AmneziaRandomTrailers.is_undef())
                    singleproxy["amnezia-wg-option"]["random-trailers"] = x.AmneziaRandomTrailers.get();
                if(!x.AmneziaDisableCookies.is_undef())
                    singleproxy["amnezia-wg-option"]["disable-cookies"] = x.AmneziaDisableCookies.get();
                if(!x.AmneziaJ1.empty())
                    singleproxy["amnezia-wg-option"]["j1"] = x.AmneziaJ1;
                if(!x.AmneziaJ2.empty())
                    singleproxy["amnezia-wg-option"]["j2"] = x.AmneziaJ2;
                if(!x.AmneziaJ3.empty())
                    singleproxy["amnezia-wg-option"]["j3"] = x.AmneziaJ3;
                if(!x.AmneziaItime.empty())
                    singleproxy["amnezia-wg-option"]["itime"] = to_int(x.AmneziaItime);
            }
            break;
        case ProxyType::OpenVPN:
            singleproxy["type"] = "openvpn";
            if(!x.TransferProtocol.empty())
                singleproxy["proto"] = toLower(x.TransferProtocol);
            if(!x.OpenVPNDev.empty())
                singleproxy["dev"] = x.OpenVPNDev;
            if(!x.EncryptMethod.empty())
                singleproxy["cipher"] = x.EncryptMethod;
            if(!x.OpenVPNDataCiphers.empty())
                singleproxy["data-ciphers"] = x.OpenVPNDataCiphers;
            if(!x.OpenVPNDataCipherFallback.empty())
                singleproxy["data-ciphers-fallback"] = x.OpenVPNDataCipherFallback;
            if(!x.Auth.empty())
                singleproxy["auth"] = x.Auth;
            if(!x.CompLZO.empty())
                singleproxy["comp-lzo"] = x.CompLZO;
            if(!x.Ca.empty())
                singleproxy["ca"] = x.Ca;
            if(!x.Certificate.empty())
                singleproxy["cert"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["key"] = x.CertificateKey;
            if(!x.OpenVPNTLSCrypt.empty())
                singleproxy["tls-crypt"] = x.OpenVPNTLSCrypt;
            if(!x.OpenVPNTLSCryptV2.empty())
                singleproxy["tls-crypt-v2"] = x.OpenVPNTLSCryptV2;
            if(!x.OpenVPNTLSAuth.empty())
                singleproxy["tls-auth"] = x.OpenVPNTLSAuth;
            if(!x.OpenVPNKeyDirection.empty())
                singleproxy["key-direction"] = x.OpenVPNKeyDirection;
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
                singleproxy["password"] = x.Password;
            if(x.Mtu > 0)
                singleproxy["mtu"] = x.Mtu;
            if(x.OpenVPNPing > 0)
                singleproxy["ping"] = x.OpenVPNPing;
            if(x.OpenVPNPingRestart > 0)
                singleproxy["ping-restart"] = x.OpenVPNPingRestart;
            if(x.OpenVPNHandshakeTimeout > 0)
                singleproxy["handshake-timeout"] = x.OpenVPNHandshakeTimeout;
            if(x.OpenVPNTranWindow >= 0)
                singleproxy["tran-window"] = x.OpenVPNTranWindow;
            if(!x.RemoteDnsResolve.is_undef())
                singleproxy["remote-dns-resolve"] = x.RemoteDnsResolve.get();
            if(!x.DnsServers.empty())
            {
                YAML::Node dnsarr;
                for(auto &d : x.DnsServers)
                    dnsarr.push_back(d);
                singleproxy["dns"] = dnsarr;
            }
            if(!x.OpenVPNPeerInfo.empty())
            {
                for(const auto &[k, v] : x.OpenVPNPeerInfo)
                    singleproxy["peer-info"][k] = v;
            }
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.IPStackMode.empty() || !x.IPStackCongestionController.empty())
            {
                YAML::Node ipstack;
                if(!x.IPStackMode.empty())
                    ipstack["mode"] = x.IPStackMode;
                if(!x.IPStackCongestionController.empty())
                    ipstack["congestion-controller"] = x.IPStackCongestionController;
                singleproxy["ip-stack"] = ipstack;
            }
            break;
        case ProxyType::SSH:
            singleproxy["type"] = "ssh";
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
                singleproxy["password"] = x.Password;
            if(!x.SSHPrivateKey.empty())
                singleproxy["private-key"] = x.SSHPrivateKey;
            if(!x.SSHPrivateKeyPassphrase.empty())
                singleproxy["private-key-passphrase"] = x.SSHPrivateKeyPassphrase;
            if(!x.SSHHostKey.empty())
                singleproxy["host-key"] = x.SSHHostKey;
            if(!x.SSHHostKeyAlgorithms.empty())
                singleproxy["host-key-algorithms"] = x.SSHHostKeyAlgorithms;
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        case ProxyType::Hysteria:
            if ((x.Up.empty() && !(x.UpSpeed || x.Up == "0")) || (x.Down.empty() && !(x.DownSpeed || x.Down == "0")))
                continue;
            singleproxy["type"] = "hysteria";
            if (!x.Ports.empty())
                singleproxy["ports"] = x.Ports;
            if (!x.Protocol.empty())
                singleproxy["protocol"] = x.Protocol;
            if (!x.OBFSParam.empty())
                singleproxy["obfs-protocol"] = x.OBFSParam;
            if (!x.Up.empty())
                singleproxy["up"] = x.Up;
            else if (x.UpSpeed || x.Up == "0")
                singleproxy["up"] = x.UpSpeed;
            if (!x.Down.empty())
                singleproxy["down"] = x.Down;
            else if (x.DownSpeed || x.Down == "0")
                singleproxy["down"] = x.DownSpeed;
            if (!x.Auth.empty())
                singleproxy["auth"] = x.Auth;
            if (!x.AuthStr.empty())
                singleproxy["auth-str"] = x.AuthStr;
            if (!x.OBFS.empty())
                singleproxy["obfs"] = x.OBFS;
            if (!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            if (!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if (!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if (!x.AlpnList.empty())
            {
                for (auto &item : x.AlpnList)
                    singleproxy["alpn"].push_back(item);
            }
            else if (!x.Alpn.empty())
                singleproxy["alpn"].push_back(x.Alpn);
            if (!x.Ca.empty())
                singleproxy["ca"] = x.Ca;
            if (!x.CaStr.empty())
                singleproxy["ca-str"] = x.CaStr;
            if (!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if (!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if (!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
            {
                if (!x.EchEnable.is_undef())
                    singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                else
                    singleproxy["ech-opts"]["enable"] = true;
                if (!x.EchConfig.empty())
                    singleproxy["ech-opts"]["config"] = x.EchConfig;
                if (!x.EchQueryServerName.empty())
                    singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
            }
            if (x.RecvWindowConn)
                singleproxy["recv-window-conn"] = x.RecvWindowConn;
            if (x.RecvWindow)
                singleproxy["recv-window"] = x.RecvWindow;
            if (!x.DisableMtuDiscovery.is_undef())
                singleproxy["disable-mtu-discovery"] = x.DisableMtuDiscovery.get();
            if (!x.TCPFastOpen.is_undef())
                singleproxy["tfo"] = x.TCPFastOpen.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            if (x.HopInterval)
                singleproxy["hop-interval"] = x.HopInterval;
            if (!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else if (!udp.is_undef())
                singleproxy["udp"] = udp.get();
            break;
        case ProxyType::Hysteria2:
            singleproxy["type"] = "hysteria2";
            if (!x.Password.empty())
                singleproxy["password"] = x.Password;
            if (!x.Auth.empty())
                singleproxy["auth"] = x.Auth;
            if (!x.Ports.empty() && x.Ports != std::to_string(x.Port))
                singleproxy["ports"] = x.Ports;
            if (!x.Up.empty())
                singleproxy["up"] = x.Up;
            else if (x.UpSpeed)
                singleproxy["up"] = x.UpSpeed;
            if (!x.Down.empty())
                singleproxy["down"] = x.Down;
            else if (x.DownSpeed)
                singleproxy["down"] = x.DownSpeed;
            if (!x.Hysteria2HopInterval.empty())
                singleproxy["hop-interval"] = x.Hysteria2HopInterval;
            else if (x.HopInterval)
                singleproxy["hop-interval"] = x.HopInterval;
            if(!x.BBRProfile.empty())
                singleproxy["bbr-profile"] = x.BBRProfile;
            if(x.UdpMTU > 0)
                singleproxy["udp-mtu"] = x.UdpMTU;
            if (!x.OBFS.empty() && x.OBFS != "none")
                singleproxy["obfs"] = x.OBFS;
            if (!x.OBFSParam.empty() && !x.OBFS.empty() && x.OBFS != "none")
                singleproxy["obfs-password"] = x.OBFSParam;
            if (x.ObfsMinPacketSize > 0)
                singleproxy["obfs-min-packet-size"] = x.ObfsMinPacketSize;
            if (x.ObfsMaxPacketSize > 0)
                singleproxy["obfs-max-packet-size"] = x.ObfsMaxPacketSize;
            if (!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            if (!x.AllowInsecure.is_undef())
                singleproxy["skip-cert-verify"] = x.AllowInsecure.get();
            else if (!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if (!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if (!x.AlpnList.empty())
            {
                for (auto &item : x.AlpnList)
                    singleproxy["alpn"].push_back(item);
            }
            else if (!x.Alpn.empty())
                singleproxy["alpn"].push_back(x.Alpn);
            if (!x.Ca.empty())
                singleproxy["ca"] = x.Ca;
            if (!x.CaStr.empty())
                singleproxy["ca-str"] = x.CaStr;
            if (!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if (!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if (!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
            {
                if (!x.EchEnable.is_undef())
                    singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                else
                    singleproxy["ech-opts"]["enable"] = true;
                if (!x.EchConfig.empty())
                    singleproxy["ech-opts"]["config"] = x.EchConfig;
                if (!x.EchQueryServerName.empty())
                    singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
            }
            if (x.CWND > 0)
                singleproxy["cwnd"] = x.CWND;
            if (x.InitialStreamReceiveWindow > 0)
                singleproxy["initial-stream-receive-window"] = x.InitialStreamReceiveWindow;
            if (x.MaxStreamReceiveWindow > 0)
                singleproxy["max-stream-receive-window"] = x.MaxStreamReceiveWindow;
            if (x.InitialConnectionReceiveWindow > 0)
                singleproxy["initial-connection-receive-window"] = x.InitialConnectionReceiveWindow;
            if (x.MaxConnectionReceiveWindow > 0)
                singleproxy["max-connection-receive-window"] = x.MaxConnectionReceiveWindow;
            if (!x.RealmEnable.is_undef() || !x.RealmServerURL.empty() || !x.RealmToken.empty() || !x.RealmID.empty() || !x.RealmStunServers.empty() || !x.RealmSNI.empty() || !x.RealmSkipCertVerify.is_undef() || !x.RealmFingerprint.empty() || !x.RealmCertificate.empty() || !x.RealmPrivateKey.empty() || !x.RealmALPN.empty())
            {
                if(!x.RealmEnable.is_undef())
                    singleproxy["realm-opts"]["enable"] = x.RealmEnable.get();
                else
                    singleproxy["realm-opts"]["enable"] = true;
                if(!x.RealmServerURL.empty())
                    singleproxy["realm-opts"]["server-url"] = x.RealmServerURL;
                if(!x.RealmToken.empty())
                    singleproxy["realm-opts"]["token"] = x.RealmToken;
                if(!x.RealmID.empty())
                    singleproxy["realm-opts"]["realm-id"] = x.RealmID;
                if(!x.RealmStunServers.empty())
                {
                    for(const auto &item : x.RealmStunServers)
                        singleproxy["realm-opts"]["stun-servers"].push_back(item);
                }
                if(!x.RealmSNI.empty())
                    singleproxy["realm-opts"]["sni"] = x.RealmSNI;
                if(!x.RealmSkipCertVerify.is_undef())
                    singleproxy["realm-opts"]["skip-cert-verify"] = x.RealmSkipCertVerify.get();
                if(!x.RealmFingerprint.empty())
                    singleproxy["realm-opts"]["fingerprint"] = x.RealmFingerprint;
                if(!x.RealmCertificate.empty())
                    singleproxy["realm-opts"]["certificate"] = x.RealmCertificate;
                if(!x.RealmPrivateKey.empty())
                    singleproxy["realm-opts"]["private-key"] = x.RealmPrivateKey;
                if(!x.RealmALPN.empty())
                {
                    for(const auto &item : x.RealmALPN)
                        singleproxy["realm-opts"]["alpn"].push_back(item);
                }
            }
            if (!x.TCPFastOpen.is_undef())
                singleproxy["tfo"] = x.TCPFastOpen.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            if (!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else if (!udp.is_undef())
                singleproxy["udp"] = udp.get();
            break;
        case ProxyType::TUIC:
            singleproxy["type"] = "tuic";
            if(!x.Token.empty())
            {
                singleproxy["token"] = x.Token;
            }
            else if(!x.UUID.empty() && !x.Password.empty())
            {
                singleproxy["uuid"] = x.UUID;
                singleproxy["password"] = x.Password;
            }
            else
            {
                continue;
            }
            if(!x.HeartbeatInterval.empty())
                singleproxy["heartbeat-interval"] = x.HeartbeatInterval;
            if(!x.AlpnList.empty())
            {
                for(auto &item : x.AlpnList)
                    singleproxy["alpn"].push_back(item);
            }
            else if(!x.Alpn.empty())
                singleproxy["alpn"].push_back(x.Alpn);
            if(!x.FastOpen.is_undef())
                singleproxy["fast-open"] = x.FastOpen.get();
            if(!x.UdpRelayMode.empty())
                singleproxy["udp-relay-mode"] = x.UdpRelayMode;
            if(!x.CongestionController.empty())
                singleproxy["congestion-controller"] = x.CongestionController;
            if(!x.BBRProfile.empty())
                singleproxy["bbr-profile"] = x.BBRProfile;
            if(x.CWND > 0)
                singleproxy["cwnd"] = x.CWND;
            if(!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            else if(!x.ServerName.empty())
                singleproxy["sni"] = x.ServerName;
            if(!x.DisableSNI.is_undef())
                singleproxy["disable-sni"] = x.DisableSNI.get();
            if(!x.ReduceRTT.is_undef())
                singleproxy["reduce-rtt"] = x.ReduceRTT.get();
            if(x.RequestTimeout != 0)
                singleproxy["request-timeout"] = x.RequestTimeout;
            if(x.MaxUdpRelayPacketSize != 0)
                singleproxy["max-udp-relay-packet-size"] = x.MaxUdpRelayPacketSize;
            if(x.MaxOpenStreams != 0)
                singleproxy["max-open-streams"] = x.MaxOpenStreams;
            if(x.RecvWindowConn > 0)
                singleproxy["recv-window-conn"] = x.RecvWindowConn;
            if(x.RecvWindow > 0)
                singleproxy["recv-window"] = x.RecvWindow;
            if(!x.DisableMtuDiscovery.is_undef())
                singleproxy["disable-mtu-discovery"] = x.DisableMtuDiscovery.get();
            if(x.MaxDatagramFrameSize > 0)
                singleproxy["max-datagram-frame-size"] = x.MaxDatagramFrameSize;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
            {
                if(!x.EchEnable.is_undef())
                    singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                else
                    singleproxy["ech-opts"]["enable"] = true;
                if(!x.EchConfig.empty())
                    singleproxy["ech-opts"]["config"] = x.EchConfig;
                if(!x.EchQueryServerName.empty())
                    singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
            }
            if(x.TuicVersion != 0)
                singleproxy["version"] = x.TuicVersion;
            if(!x.UDPOverStream.is_undef())
                singleproxy["udp-over-stream"] = x.UDPOverStream.get();
            if(x.UDPOverStreamVersion > 0)
                singleproxy["udp-over-stream-version"] = x.UDPOverStreamVersion;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!x.IP.empty())
                singleproxy["ip"] = x.IP;
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            break;
        case ProxyType::GostRelay:
            singleproxy["type"] = "gost-relay";
            if(x.GostRelayForward)
                singleproxy["forward"] = true;
            if(x.GostRelayWS)
            {
                singleproxy["ws"] = true;
                if(!x.GostRelayWSPath.empty())
                    singleproxy["ws-opts"]["path"] = x.GostRelayWSPath;
                applyEncodedHeaders(x.GostRelayWSHeaders, singleproxy["ws-opts"]["headers"]);
            }
            if(!x.SmuxEnabled.is_undef())
                singleproxy["mux"] = x.SmuxEnabled.get();
            if(x.TLSSecure)
                singleproxy["tls"] = true;
            if(!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            else if(!x.ServerName.empty())
                singleproxy["sni"] = x.ServerName;
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
                singleproxy["password"] = x.Password;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.ClientFingerprint.empty())
                singleproxy["client-fingerprint"] = x.ClientFingerprint;
            if(!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            if(!x.UnderlyingProxy.empty())
                singleproxy["dialer-proxy"] = x.UnderlyingProxy;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        case ProxyType::Masque:
            singleproxy["type"] = "masque";
            if(!x.PrivateKey.empty())
                singleproxy["private-key"] = x.PrivateKey;
            if(!x.PublicKey.empty())
                singleproxy["public-key"] = x.PublicKey;
            if(!x.IP.empty())
                singleproxy["ip"] = x.IP;
            if(!x.MasqueIPv6.empty())
                singleproxy["ipv6"] = x.MasqueIPv6;
            if(!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            if(!x.TransferProtocol.empty())
                singleproxy["network"] = x.TransferProtocol;
            if(x.Mtu > 0)
                singleproxy["mtu"] = x.Mtu;
            if(x.CWND > 0)
                singleproxy["cwnd"] = x.CWND;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            if(!x.UnderlyingProxy.empty())
                singleproxy["dialer-proxy"] = x.UnderlyingProxy;
            if(!x.RemoteDnsResolve.is_undef())
                singleproxy["remote-dns-resolve"] = x.RemoteDnsResolve.get();
            if(!x.DnsServers.empty())
            {
                YAML::Node dnsarr;
                for(auto &d : x.DnsServers)
                    dnsarr.push_back(d);
                singleproxy["dns"] = dnsarr;
            }
            if(!x.CongestionController.empty())
                singleproxy["congestion-controller"] = x.CongestionController;
            if(!x.BBRProfile.empty())
                singleproxy["bbr-profile"] = x.BBRProfile;
            if(!x.MasqueURI.empty())
                singleproxy["uri"] = x.MasqueURI;
            if(x.HandshakeTimeout > 0)
                singleproxy["handshake-timeout"] = x.HandshakeTimeout;
            if(!x.AllowInsecure.is_undef())
                singleproxy["skip-cert-verify"] = x.AllowInsecure.get();
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            if(!x.IPStackMode.empty() || !x.IPStackCongestionController.empty())
            {
                YAML::Node ipstack;
                if(!x.IPStackMode.empty())
                    ipstack["mode"] = x.IPStackMode;
                if(!x.IPStackCongestionController.empty())
                    ipstack["congestion-controller"] = x.IPStackCongestionController;
                singleproxy["ip-stack"] = ipstack;
            }
            break;
        case ProxyType::VLESS:
            singleproxy["type"] = "vless";
            singleproxy["uuid"] = x.UUID;
            if(x.TLSSecure || x.TLSStr == "reality")
                singleproxy["tls"] = true;
            if(!x.Encryption.empty() && x.Encryption != "none")
                singleproxy["encryption"] = x.Encryption;
            if(!x.AlpnList.empty())
                for(auto &item: x.AlpnList)
                    singleproxy["alpn"].push_back(item);
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!x.XUDP.is_undef())
                singleproxy["xudp"] = x.XUDP.get();
            else if(xudp && !xudp.is_undef())
                singleproxy["xudp"] = xudp.get();
            if(!x.PacketAddr.is_undef())
                singleproxy["packet-addr"] = x.PacketAddr.get();
            if(!x.PacketEncoding.empty())
                singleproxy["packet-encoding"] = x.PacketEncoding;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            else if(!x.AllowInsecure.is_undef())
                singleproxy["skip-cert-verify"] = x.AllowInsecure.get();
            if(!x.SNI.empty())
                singleproxy["servername"] = x.SNI;
            else if(!x.ServerName.empty())
                singleproxy["servername"] = x.ServerName;
            else if(!x.Host.empty() && x.TransferProtocol != "grpc")
                singleproxy["servername"] = x.Host;
            if(!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.ClientFingerprint.empty())
                singleproxy["client-fingerprint"] = x.ClientFingerprint;
            else if(!x.Fingerprint.empty() && x.TLSSecure)
                singleproxy["client-fingerprint"] = x.Fingerprint;
            if(!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if(x.XTLS == 2)
                singleproxy["flow"] = "xtls-rprx-vision";
            else if(!x.Flow.empty())
                singleproxy["flow"] = x.Flow;
            if(!x.FlowShow.is_undef())
                singleproxy["flow-show"] = x.FlowShow.get();
            if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
            {
                if(!x.EchEnable.is_undef())
                    singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                else
                    singleproxy["ech-opts"]["enable"] = true;
                if(!x.EchConfig.empty())
                    singleproxy["ech-opts"]["config"] = x.EchConfig;
                if(!x.EchQueryServerName.empty())
                    singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
            }
            if(!x.ObfsPassword.empty() || x.ObfsVersion > 0)
            {
                if(x.ObfsVersion > 0)
                {
                    singleproxy["shadow-tls-opts"]["password"] = x.ObfsPassword;
                    singleproxy["shadow-tls-opts"]["version"] = x.ObfsVersion;
                }
                else if(!x.ObfsVersionHint.empty() || !x.ObfsRestlsScript.empty())
                {
                    singleproxy["restls-opts"]["password"] = x.ObfsPassword;
                    if(!x.ObfsVersionHint.empty())
                        singleproxy["restls-opts"]["version-hint"] = x.ObfsVersionHint;
                    if(!x.ObfsRestlsScript.empty())
                        singleproxy["restls-opts"]["restls-script"] = x.ObfsRestlsScript;
                }
                else if(!x.ObfsUsername.empty())
                {
                    singleproxy["jls-opts"]["username"] = x.ObfsUsername;
                    singleproxy["jls-opts"]["password"] = x.ObfsPassword;
                }
            }
            switch(hash_(x.TransferProtocol))
            {
                case "tcp"_hash:
                    singleproxy["network"] = x.TransferProtocol;
                    if(!x.PublicKey.empty() || x.Flow == "xtls-rprx-vision")
                    {
                        if(x.ClientFingerprint.empty() && x.Fingerprint.empty())
                            singleproxy["client-fingerprint"] = "chrome";
                        else if(!x.ClientFingerprint.empty())
                            singleproxy["client-fingerprint"] = x.ClientFingerprint;
                        else if(!x.Fingerprint.empty() && x.TLSSecure)
                            singleproxy["client-fingerprint"] = x.Fingerprint;
                    }
                    if(singleproxy["host"].IsDefined())
                        singleproxy.remove("host");
                    if(singleproxy["path"].IsDefined())
                        singleproxy.remove("path");
                    if(!x.PublicKey.empty())
                    {
                        singleproxy["reality-opts"]["public-key"] = x.PublicKey;
                        singleproxy["reality-opts"]["short-id"] = x.ShortID;
                        if(!x.ServerName.empty())
                            singleproxy["reality-opts"]["servername"] = x.ServerName;
                        else if(!x.SNI.empty())
                            singleproxy["reality-opts"]["servername"] = x.SNI;
                        if(!x.SpiderX.empty())
                            singleproxy["reality-opts"]["spiderX"] = x.SpiderX;
                        if(!x.SupportX25519Mlkem768.is_undef())
                            singleproxy["reality-opts"]["support-x25519mlkem768"] = x.SupportX25519Mlkem768.get();
                    }
                    if(!x.EchConfig.empty())
                    {
                        singleproxy["ech-opts"]["enable"] = true;
                        singleproxy["ech-opts"]["config"] = x.EchConfig;
                    if(!x.EchQueryServerName.empty())
                        singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
                    }
                    break;
                case "ws"_hash:
                    singleproxy["network"] = x.TransferProtocol;
                    if((x.TLSSecure && !x.Fingerprint.empty()) || (x.TLSStr == "reality" && !x.ClientFingerprint.empty()))
                    {
                        if(!x.ClientFingerprint.empty())
                            singleproxy["client-fingerprint"] = x.ClientFingerprint;
                        else if(!x.Fingerprint.empty() && x.TLSSecure)
                            singleproxy["client-fingerprint"] = x.Fingerprint;
                    }
                    if(ext.clash_new_field_name)
                    {
                        if(!x.WsPath.empty())
                            singleproxy["ws-opts"]["path"] = x.WsPath;
                        else
                            singleproxy["ws-opts"]["path"] = x.Path;
                        applyEncodedHeaders(x.WsHeadersMap, singleproxy["ws-opts"]["headers"]);
                        if(!x.Host.empty())
                            singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
                        if(!x.Edge.empty())
                            singleproxy["ws-opts"]["headers"]["Edge"] = x.Edge;
                        if(!x.WsEarlyDataHeaderName.empty())
                            singleproxy["ws-opts"]["early-data-header-name"] = x.WsEarlyDataHeaderName;
                        if(x.WsMaxEarlyData > 0)
                            singleproxy["ws-opts"]["max-early-data"] = x.WsMaxEarlyData;
                        if(!x.V2rayHttpUpgrade.is_undef())
                            singleproxy["ws-opts"]["v2ray-http-upgrade"] = x.V2rayHttpUpgrade.get();
                        if(!x.V2rayHttpUpgradeFastOpen.is_undef())
                            singleproxy["ws-opts"]["v2ray-http-upgrade-fast-open"] = x.V2rayHttpUpgradeFastOpen.get();
                    }
                    else
                    {
                        singleproxy["ws-path"] = x.Path;
                        if(!x.Host.empty())
                            singleproxy["ws-headers"]["Host"] = x.Host;
                        if(!x.Edge.empty())
                            singleproxy["ws-headers"]["Edge"] = x.Edge;
                    }
                    if(!x.PublicKey.empty())
                    {
                        singleproxy["reality-opts"]["public-key"] = x.PublicKey;
                        singleproxy["reality-opts"]["short-id"] = x.ShortID;
                        if(!x.ServerName.empty())
                            singleproxy["reality-opts"]["servername"] = x.ServerName;
                        else if(!x.SNI.empty())
                            singleproxy["reality-opts"]["servername"] = x.SNI;
                        if(!x.SpiderX.empty())
                            singleproxy["reality-opts"]["spiderX"] = x.SpiderX;
                        if(!x.SupportX25519Mlkem768.is_undef())
                            singleproxy["reality-opts"]["support-x25519mlkem768"] = x.SupportX25519Mlkem768.get();
                    }
                    break;
                case "http"_hash:
                    singleproxy["network"] = x.TransferProtocol;
                    singleproxy["http-opts"]["method"] = x.HTTPOptsMethod.empty() ? "GET" : x.HTTPOptsMethod;
                    if(!x.HTTPOptsPaths.empty())
                    {
                        for(const auto &item : x.HTTPOptsPaths)
                            singleproxy["http-opts"]["path"].push_back(item);
                    }
                    else
                    {
                        singleproxy["http-opts"]["path"].push_back(x.Path.empty() ? "/" : x.Path);
                    }
                    applyEncodedHeadersMultiValue(x.HTTPOptsHeaders, singleproxy["http-opts"]["headers"]);
                    if(!x.Host.empty())
                        singleproxy["http-opts"]["headers"]["Host"].push_back(x.Host);
                    if(!x.Edge.empty())
                        singleproxy["http-opts"]["headers"]["Edge"].push_back(x.Edge);
                    break;
                case "h2"_hash:
                    singleproxy["network"] = x.TransferProtocol;
                    singleproxy["h2-opts"]["path"] = x.Path.empty() ? "/" : x.Path;
                    if(!x.H2Hosts.empty())
                    {
                        for(const auto &item : x.H2Hosts)
                            singleproxy["h2-opts"]["host"].push_back(item);
                    }
                    else if(!x.Host.empty())
                        singleproxy["h2-opts"]["host"].push_back(x.Host);
                    break;
                case "xhttp"_hash:
                    singleproxy["network"] = x.TransferProtocol;
                    applyClashXhttpOptions(singleproxy, x);
                    break;
                case "grpc"_hash:
                    singleproxy["network"] = x.TransferProtocol;
                    singleproxy["grpc-opts"]["grpc-mode"] = x.GRPCMode;
                    if(!x.GrpcServiceName.empty())
                        singleproxy["grpc-opts"]["grpc-service-name"] = x.GrpcServiceName;
                    else if(!x.Path.empty())
                        singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
                    if(!x.GrpcUserAgent.empty())
                        singleproxy["grpc-opts"]["grpc-user-agent"] = x.GrpcUserAgent;
                    if(x.GrpcPingInterval > 0)
                        singleproxy["grpc-opts"]["ping-interval"] = (int)x.GrpcPingInterval;
                    if(x.GrpcMaxConnections > 0)
                        singleproxy["grpc-opts"]["max-connections"] = (int)x.GrpcMaxConnections;
                    if(x.GrpcMinStreams > 0)
                        singleproxy["grpc-opts"]["min-streams"] = (int)x.GrpcMinStreams;
                    if(x.GrpcMaxStreams > 0)
                        singleproxy["grpc-opts"]["max-streams"] = (int)x.GrpcMaxStreams;
                    if(!x.PublicKey.empty() || x.Flow == "xtls-rprx-vision")
                    {
                        if(x.ClientFingerprint.empty() && x.Fingerprint.empty())
                            singleproxy["client-fingerprint"] = "chrome";
                        else if(!x.ClientFingerprint.empty())
                            singleproxy["client-fingerprint"] = x.ClientFingerprint;
                        else if(!x.Fingerprint.empty() && x.TLSSecure)
                            singleproxy["client-fingerprint"] = x.Fingerprint;
                    }
                    if(!x.PublicKey.empty())
                    {
                        singleproxy["reality-opts"]["public-key"] = x.PublicKey;
                        singleproxy["reality-opts"]["short-id"] = x.ShortID;
                        if(!x.ServerName.empty())
                            singleproxy["reality-opts"]["servername"] = x.ServerName;
                        else if(!x.SNI.empty())
                            singleproxy["reality-opts"]["servername"] = x.SNI;
                        if(!x.SpiderX.empty())
                            singleproxy["reality-opts"]["spiderX"] = x.SpiderX;
                        if(!x.SupportX25519Mlkem768.is_undef())
                            singleproxy["reality-opts"]["support-x25519mlkem768"] = x.SupportX25519Mlkem768.get();
                    }
                    break;
                case "quic"_hash:
                    singleproxy["network"] = x.TransferProtocol;
                    if(!x.QUICSecure.empty())
                        singleproxy["quic-opts"]["security"] = x.QUICSecure;
                    else if(!x.Host.empty())
                        singleproxy["quic-opts"]["security"] = x.Host;
                    if(!x.QUICSecret.empty())
                        singleproxy["quic-opts"]["key"] = x.QUICSecret;
                    else if(!x.Path.empty())
                        singleproxy["quic-opts"]["key"] = x.Path;
                    if(!x.PublicKey.empty() || x.Flow == "xtls-rprx-vision")
                    {
                        if(x.ClientFingerprint.empty() && x.Fingerprint.empty())
                            singleproxy["client-fingerprint"] = "chrome";
                        else if(!x.ClientFingerprint.empty())
                            singleproxy["client-fingerprint"] = x.ClientFingerprint;
                        else if(!x.Fingerprint.empty() && x.TLSSecure)
                            singleproxy["client-fingerprint"] = x.Fingerprint;
                    }
                    if(!x.PublicKey.empty())
                    {
                        singleproxy["reality-opts"]["public-key"] = x.PublicKey;
                        singleproxy["reality-opts"]["short-id"] = x.ShortID;
                        if(!x.ServerName.empty())
                            singleproxy["reality-opts"]["servername"] = x.ServerName;
                        else if(!x.SNI.empty())
                            singleproxy["reality-opts"]["servername"] = x.SNI;
                        if(!x.SpiderX.empty())
                            singleproxy["reality-opts"]["spiderX"] = x.SpiderX;
                        if(!x.SupportX25519Mlkem768.is_undef())
                            singleproxy["reality-opts"]["support-x25519mlkem768"] = x.SupportX25519Mlkem768.get();
                    }
                    break;
                default:
                    continue;
            }
            break;
        case ProxyType::Mieru:
            singleproxy["type"] = "mieru";
            if(!x.Password.empty())
                singleproxy["password"] = x.Password;
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Multiplexing.empty())
                singleproxy["multiplexing"] = x.Multiplexing;
            if(!x.TransferProtocol.empty())
                singleproxy["transport"] = x.TransferProtocol;
            if(!x.Ports.empty())
            {
                singleproxy["port-range"] = x.Ports;
                singleproxy.remove("port");
            }
            if(!x.PortRange.empty())
                singleproxy["port-range"] = x.PortRange;
            if(!x.HandshakeMode.empty())
                singleproxy["handshake-mode"] = x.HandshakeMode;
            if(!x.TrafficPattern.empty())
                singleproxy["traffic-pattern"] = x.TrafficPattern;
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        case ProxyType::Sudoku:
            singleproxy["type"] = "sudoku";
            if(!x.Key.empty())
                singleproxy["key"] = x.Key;
            if(!x.AEAD.empty())
                singleproxy["aead-method"] = x.AEAD;
            if(x.PaddingMin > 0)
                singleproxy["padding-min"] = x.PaddingMin;
            if(x.PaddingMax > 0)
                singleproxy["padding-max"] = x.PaddingMax;
            if(x.PaddingRate >= 0)
                singleproxy["padding-rate"] = x.PaddingRate;
            if(!x.TableType.empty())
                singleproxy["table-type"] = x.TableType;
            if(!x.ServerKey.empty())
                singleproxy["server-key"] = x.ServerKey;
            if(!x.UDPMode.empty())
                singleproxy["udp-mode"] = x.UDPMode;
            if(x.Conns > 0)
                singleproxy["conns"] = x.Conns;
            if(!x.CustomTable.empty())
                singleproxy["custom-table"] = x.CustomTable;
            if(!x.CustomTables.empty())
            {
                YAML::Node ctNode;
                for(const std::string &t : x.CustomTables)
                    ctNode.push_back(t);
                singleproxy["custom-tables"] = ctNode;
            }
            if(x.HandshakeTimeout > 0)
                singleproxy["handshake-timeout"] = x.HandshakeTimeout;
            if(!x.EnablePureDownlink.is_undef())
                singleproxy["enable-pure-downlink"] = x.EnablePureDownlink.get();
            {
                // mihomo sudoku v2 (selected by server-key) ignores every v1-only field, so do not emit them at all.
                const bool sudokuV2 = !x.ServerKey.empty();
                if(!sudokuV2 && !x.HTTPMaskMultiplex.empty())
                    singleproxy["multiplex"] = x.HTTPMaskMultiplex;
                // v2 only reads disable, tls and host from the httpmask object; mode, path-root and multiplex are v1-only and are rejected by mihomo when v2 is in use.
                const bool hasHTTPMask = !x.DisableHTTPMask.is_undef() || !x.HTTPMask.is_undef() || !x.HTTPMaskTLS.is_undef() || !x.HTTPMaskHost.empty() || (!sudokuV2 && (!x.HTTPMaskMode.empty() || !x.PathRoot.empty() || !x.HTTPMaskMultiplex.empty()));
                if(hasHTTPMask)
                {
                    YAML::Node httpmask;
                    if(!x.DisableHTTPMask.is_undef())
                        httpmask["disable"] = x.DisableHTTPMask.get();
                    else if(!x.HTTPMask.is_undef())
                        httpmask["disable"] = !x.HTTPMask.get();
                    if(!sudokuV2 && !x.HTTPMaskMode.empty())
                        httpmask["mode"] = x.HTTPMaskMode;
                    if(!x.HTTPMaskTLS.is_undef())
                        httpmask["tls"] = x.HTTPMaskTLS.get();
                    if(!x.HTTPMaskHost.empty())
                        httpmask["host"] = x.HTTPMaskHost;
                    if(!sudokuV2 && !x.PathRoot.empty())
                        httpmask["path-root"] = x.PathRoot;
                    if(!sudokuV2 && !x.HTTPMaskMultiplex.empty())
                        httpmask["multiplex"] = x.HTTPMaskMultiplex;
                    singleproxy["httpmask"] = httpmask;
                }
            }
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        case ProxyType::TrustTunnel:
            singleproxy["type"] = "trusttunnel";
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
                singleproxy["password"] = x.Password;
            if(!x.SNI.empty() || !x.ServerName.empty())
                singleproxy["sni"] = x.SNI.empty() ? x.ServerName : x.SNI;
            if(!x.AlpnList.empty())
            {
                for(auto &item : x.AlpnList)
                    singleproxy["alpn"].push_back(item);
            }
            else if(!x.Alpn.empty())
                singleproxy["alpn"].push_back(x.Alpn);
            if(!x.ClientFingerprint.empty())
                singleproxy["client-fingerprint"] = x.ClientFingerprint;
            if(!x.HealthCheck.is_undef())
                singleproxy["health-check"] = x.HealthCheck.get();
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.QUIC.is_undef())
                singleproxy["quic"] = x.QUIC.get();
            if(!x.CongestionController.empty())
                singleproxy["congestion-controller"] = x.CongestionController;
            if(!x.BBRProfile.empty())
                singleproxy["bbr-profile"] = x.BBRProfile;
            if(x.CWND > 0)
                singleproxy["cwnd"] = x.CWND;
            if(!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
            {
                if(!x.EchEnable.is_undef())
                    singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                else
                    singleproxy["ech-opts"]["enable"] = true;
                if(!x.EchConfig.empty())
                    singleproxy["ech-opts"]["config"] = x.EchConfig;
                if(!x.EchQueryServerName.empty())
                    singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
            }
            if(x.GrpcMaxConnections > 0)
                singleproxy["max-connections"] = x.GrpcMaxConnections;
            if(x.GrpcMinStreams > 0)
                singleproxy["min-streams"] = x.GrpcMinStreams;
            if(x.GrpcMaxStreams > 0)
                singleproxy["max-streams"] = x.GrpcMaxStreams;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        case ProxyType::Tailscale:
            singleproxy["type"] = "tailscale";
            if(!x.Hostname.empty())
                singleproxy["hostname"] = x.Hostname;
            if(!x.TailscaleAuthKey.empty())
                singleproxy["auth-key"] = x.TailscaleAuthKey;
            if(!x.TailscaleControlURL.empty())
                singleproxy["control-url"] = x.TailscaleControlURL;
            if(!x.TailscaleStateDir.empty())
                singleproxy["state-dir"] = x.TailscaleStateDir;
            if(!x.TailscaleEphemeral.is_undef())
                singleproxy["ephemeral"] = x.TailscaleEphemeral.get();
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!x.TailscaleAcceptRoutes.is_undef())
                singleproxy["accept-routes"] = x.TailscaleAcceptRoutes.get();
            if(!x.TailscaleExitNode.empty())
                singleproxy["exit-node"] = x.TailscaleExitNode;
            if(!x.TailscaleExitNodeAllowLANAccess.is_undef())
                singleproxy["exit-node-allow-lan-access"] = x.TailscaleExitNodeAllowLANAccess.get();
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        case ProxyType::ZeroTier:
            singleproxy["type"] = "zerotier";
            if(!x.Hostname.empty())
                singleproxy["hostname"] = x.Hostname;
            if(!x.ZeroTierNetwork.empty())
                singleproxy["network"] = x.ZeroTierNetwork;
            if(!x.ZeroTierStateDir.empty())
                singleproxy["state-dir"] = x.ZeroTierStateDir;
            if(!x.ZeroTierIdentitySecret.empty())
                singleproxy["identity-secret"] = x.ZeroTierIdentitySecret;
            if(!x.ZeroTierPlanet.empty())
                singleproxy["planet"] = x.ZeroTierPlanet;
            if(!x.IPStackMode.empty() || !x.IPStackCongestionController.empty())
            {
                YAML::Node ipstack;
                if(!x.IPStackMode.empty())
                    ipstack["mode"] = x.IPStackMode;
                if(!x.IPStackCongestionController.empty())
                    ipstack["congestion-controller"] = x.IPStackCongestionController;
                singleproxy["ip-stack"] = ipstack;
            }
            if(x.Mtu > 0)
                singleproxy["mtu"] = x.Mtu;
            if(x.ZeroTierPhysicalMTU > 0)
                singleproxy["physical-mtu"] = x.ZeroTierPhysicalMTU;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            if(!x.RemoteDnsResolve.is_undef())
                singleproxy["remote-dns-resolve"] = x.RemoteDnsResolve.get();
            if(!x.DnsServers.empty())
                singleproxy["dns"] = x.DnsServers;
            if(!x.ZeroTierLowBandwidth.is_undef())
                singleproxy["low-bandwidth"] = x.ZeroTierLowBandwidth.get();
            if(!x.ZeroTierEncryptedHello.is_undef())
                singleproxy["encrypted-hello"] = x.ZeroTierEncryptedHello.get();
            if(x.ZeroTierPrimaryPort != 0)
                singleproxy["primary-port"] = x.ZeroTierPrimaryPort;
            if(x.ZeroTierSecondaryPort != 0)
                singleproxy["secondary-port"] = x.ZeroTierSecondaryPort;
            if(!x.ZeroTierTCPFallbackMode.empty())
                singleproxy["tcp-fallback-mode"] = x.ZeroTierTCPFallbackMode;
            if(!x.ZeroTierTCPFallbackRelay.empty())
                singleproxy["tcp-fallback-relay"] = x.ZeroTierTCPFallbackRelay;
            if(!x.ZeroTierOrbit.empty())
            {
                for(const auto &orbit : x.ZeroTierOrbit)
                {
                    std::string world = orbit, seed;
                    string_size pos = world.find('|');
                    if(pos != std::string::npos)
                    {
                        seed = world.substr(pos + 1);
                        world.erase(pos);
                    }
                    if(world.empty())
                        continue;
                    singleproxy["orbit"].push_back(YAML::Node(YAML::NodeType::Map));
                    YAML::Node orbitNode = singleproxy["orbit"][singleproxy["orbit"].size() - 1];
                    orbitNode["world"] = world;
                    if(!seed.empty())
                        orbitNode["seed"] = seed;
                }
            }
            if(!x.ZeroTierRemoteTraceTarget.empty())
                singleproxy["remote-trace-target"] = x.ZeroTierRemoteTraceTarget;
            if(x.ZeroTierRemoteTraceLevel > 0)
                singleproxy["remote-trace-level"] = x.ZeroTierRemoteTraceLevel;
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        case ProxyType::AnyTLS:
            singleproxy["type"] = "anytls";
            singleproxy["password"] = x.Password;
            if(!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            if(!x.AlpnList.empty())
            {
                for(auto &item : x.AlpnList)
                    singleproxy["alpn"].push_back(item);
            }
            else if(!x.Alpn.empty())
                singleproxy["alpn"].push_back(x.Alpn);
            if(!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if(!x.ClientFingerprint.empty())
                singleproxy["client-fingerprint"] = x.ClientFingerprint;
            if(!x.Certificate.empty())
                singleproxy["certificate"] = x.Certificate;
            if(!x.CertificateKey.empty())
                singleproxy["private-key"] = x.CertificateKey;
            if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
            {
                if(!x.EchEnable.is_undef())
                    singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                else
                    singleproxy["ech-opts"]["enable"] = true;
                if(!x.EchConfig.empty())
                    singleproxy["ech-opts"]["config"] = x.EchConfig;
                if(!x.EchQueryServerName.empty())
                    singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
            }
            if(x.IdleSessionCheckInterval != 0)
                singleproxy["idle-session-check-interval"] = x.IdleSessionCheckInterval;
            if(x.IdleSessionTimeout != 0)
                singleproxy["idle-session-timeout"] = x.IdleSessionTimeout;
            if(x.MinIdleSession != 0)
                singleproxy["min-idle-session"] = x.MinIdleSession;
            if(!x.ClientMetadata.empty())
                singleproxy["client-metadata"] = x.ClientMetadata;
            if(!x.Reuse.is_undef())
                singleproxy["reuse"] = x.Reuse.get();
            if(!x.DisableReuse.is_undef())
                singleproxy["disable-reuse"] = x.DisableReuse.get();
            if(!x.PaddingScheme.empty())
                singleproxy["padding-scheme"] = x.PaddingScheme;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.NameCertVerify.empty())
                singleproxy["name-cert-verify"] = x.NameCertVerify;
            if(!x.ObfsPassword.empty() || x.ObfsVersion > 0)
            {
                if(x.ObfsVersion > 0)
                {
                    singleproxy["shadow-tls-opts"]["password"] = x.ObfsPassword;
                    singleproxy["shadow-tls-opts"]["version"] = x.ObfsVersion;
                }
                else if(!x.ObfsVersionHint.empty() || !x.ObfsRestlsScript.empty())
                {
                    singleproxy["restls-opts"]["password"] = x.ObfsPassword;
                    if(!x.ObfsVersionHint.empty())
                        singleproxy["restls-opts"]["version-hint"] = x.ObfsVersionHint;
                    if(!x.ObfsRestlsScript.empty())
                        singleproxy["restls-opts"]["restls-script"] = x.ObfsRestlsScript;
                }
                else if(!x.ObfsUsername.empty())
                {
                    singleproxy["jls-opts"]["username"] = x.ObfsUsername;
                    singleproxy["jls-opts"]["password"] = x.ObfsPassword;
                }
            }
            break;
        case ProxyType::Naive:
            singleproxy["type"] = "naive";
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            singleproxy["password"] = x.Password;
            if(!x.NaiveProtocol.empty() && x.NaiveProtocol != "https")
                singleproxy["protocol"] = x.NaiveProtocol;
            if(x.NaiveProtocol != "http")
            {
                if(!x.SNI.empty())
                    singleproxy["sni"] = x.SNI;
                if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
                {
                    if(!x.EchEnable.is_undef())
                        singleproxy["ech-opts"]["enable"] = x.EchEnable.get();
                    else
                        singleproxy["ech-opts"]["enable"] = true;
                    if(!x.EchConfig.empty())
                        singleproxy["ech-opts"]["config"] = x.EchConfig;
                    if(!x.EchQueryServerName.empty())
                        singleproxy["ech-opts"]["query-server-name"] = x.EchQueryServerName;
                }
            }
            if(!x.Ca.empty())
                singleproxy["ca"] = x.Ca;
            else if(!x.Certificate.empty())
                singleproxy["ca"] = x.Certificate;
            if(!x.UDPoverTCP.is_undef())
                singleproxy["udp-over-tcp"] = x.UDPoverTCP.get();
            if(x.UDPOverTCPVersion > 0)
                singleproxy["udp-over-tcp-version"] = x.UDPOverTCPVersion;
            if(x.NaiveInsecureConcurrency > 0)
                singleproxy["insecure-concurrency"] = x.NaiveInsecureConcurrency;
            if(x.NaiveIdleTimeout > 0)
                singleproxy["idle-timeout"] = x.NaiveIdleTimeout;
            if(x.NaiveTunnelTimeout > 0)
                singleproxy["tunnel-timeout"] = x.NaiveTunnelTimeout;
            if(!x.NaiveExtraHeaders.empty())
                singleproxy["extra-headers"] = x.NaiveExtraHeaders;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            break;
        case ProxyType::Tsubasa:
            singleproxy["type"] = "tsubasa";
            singleproxy["password"] = x.Password;
            if(!x.TsubasaPorts.empty())
                singleproxy["ports"] = x.TsubasaPorts;
            if(!x.TsubasaServers.empty())
            {
                for(const auto &item : x.TsubasaServers)
                    singleproxy["servers"].push_back(item);
            }
            if(!x.TsubasaKeepAlive.empty())
                singleproxy["keepalive"] = x.TsubasaKeepAlive;
            if(!x.TsubasaHop.empty())
                singleproxy["hop"] = x.TsubasaHop;
            if(!x.TsubasaHello.empty())
                singleproxy["hello"] = x.TsubasaHello;
            if(!x.TsubasaWindow.empty())
                singleproxy["window"] = x.TsubasaWindow;
            if(!x.TsubasaPolicy.empty())
                singleproxy["policy"] = x.TsubasaPolicy;
            if(x.TsubasaMTU > 0)
                singleproxy["mtu"] = x.TsubasaMTU;
            if(!x.TsubasaConnWindow.empty())
                singleproxy["conn-window"] = x.TsubasaConnWindow;
            if(!x.TsubasaStreamWindow.empty())
                singleproxy["stream-window"] = x.TsubasaStreamWindow;
            if(!x.TsubasaStreamSendBuffer.empty())
                singleproxy["stream-send-buffer"] = x.TsubasaStreamSendBuffer;
            if(!x.TsubasaMaxRate.empty())
                singleproxy["max-rate"] = x.TsubasaMaxRate;
            if(!x.TsubasaTailRepair.is_undef())
                singleproxy["tail-repair"] = x.TsubasaTailRepair.get();
            if(!x.TsubasaReorder.is_undef())
                singleproxy["reorder"] = x.TsubasaReorder.get();
            if(!x.TsubasaReorderHold.empty())
                singleproxy["reorder-hold"] = x.TsubasaReorderHold;
            if(x.TsubasaReorderDepth > 0)
                singleproxy["reorder-depth"] = x.TsubasaReorderDepth;
            if(x.TsubasaFECGen > 0)
                singleproxy["fec-gen"] = x.TsubasaFECGen;
            if(x.TsubasaFECMin > 0)
                singleproxy["fec-min"] = x.TsubasaFECMin;
            if(x.TsubasaFECMax > 0)
                singleproxy["fec-max"] = x.TsubasaFECMax;
            if(!x.TsubasaFECFlush.empty())
                singleproxy["fec-flush"] = x.TsubasaFECFlush;
            if(!x.TsubasaFECAdapt.empty())
                singleproxy["fec-adapt"] = x.TsubasaFECAdapt;
            if(x.TsubasaFECTarget > 0)
                singleproxy["fec-target"] = x.TsubasaFECTarget;
            if(!x.TsubasaCalibrate.is_undef())
                singleproxy["calibrate"] = x.TsubasaCalibrate.get();
            if(!x.TsubasaCalibrateSizes.empty())
            {
                for(const auto &item : x.TsubasaCalibrateSizes)
                    singleproxy["calibrate-sizes"].push_back(to_int(item));
            }
            if(x.TsubasaCalibrateMin > 0)
                singleproxy["calibrate-min"] = x.TsubasaCalibrateMin;
            if(x.TsubasaCalibrateMax > 0)
                singleproxy["calibrate-max"] = x.TsubasaCalibrateMax;
            if(x.TsubasaCalibrateRepeat > 0)
                singleproxy["calibrate-repeat"] = x.TsubasaCalibrateRepeat;
            if(!x.TsubasaCalibrateTimeout.empty())
                singleproxy["calibrate-timeout"] = x.TsubasaCalibrateTimeout;
            if(!x.TsubasaCalibrateInterval.empty())
                singleproxy["calibrate-interval"] = x.TsubasaCalibrateInterval;
            if(!x.TsubasaPMTU.is_undef())
                singleproxy["pmtu"] = x.TsubasaPMTU.get();
            if(x.TsubasaPaths > 0)
                singleproxy["paths"] = x.TsubasaPaths;
            if(!x.TsubasaAlso.empty())
            {
                for(const auto &item : x.TsubasaAlso)
                    singleproxy["also"].push_back(item);
            }
            if(!x.TsubasaFEC.is_undef())
                singleproxy["fec"] = x.TsubasaFEC.get();
            if(!x.TsubasaHARQ.is_undef())
                singleproxy["harq"] = x.TsubasaHARQ.get();
            if(!x.TsubasaCC.is_undef())
                singleproxy["cc"] = x.TsubasaCC.get();
            if(!x.TsubasaObfs.is_undef())
                singleproxy["obfs"] = x.TsubasaObfs.get();
            if(!x.TsubasaObfsPrefix.empty())
                singleproxy["obfs-prefix"] = x.TsubasaObfsPrefix;
            if(!x.TsubasaAutotune.empty())
                singleproxy["autotune"] = x.TsubasaAutotune;
            if(!x.TsubasaLook.empty())
                singleproxy["look"] = x.TsubasaLook;
            if(!x.TsubasaLookName.empty())
                singleproxy["look-name"] = x.TsubasaLookName;
            if(!x.TsubasaRests.is_undef())
                singleproxy["rests"] = x.TsubasaRests.get();
            if(!x.TsubasaRenewFlows.is_undef())
                singleproxy["renew-flows"] = x.TsubasaRenewFlows.get();
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            break;
        case ProxyType::ShadowQuic:
            singleproxy["type"] = "shadow-quic";
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
                singleproxy["password"] = x.Password;
            if(!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            if(!x.AlpnList.empty())
            {
                for(auto &item : x.AlpnList)
                    singleproxy["alpn"].push_back(item);
            }
            else if(!x.Alpn.empty())
                singleproxy["alpn"].push_back(x.Alpn);
            if(!x.QUICVersions.empty())
            {
                for(auto &item : x.QUICVersions)
                    singleproxy["quic-versions"].push_back(item);
            }
            if(!x.UDPOverStream.is_undef())
                singleproxy["udp-over-stream"] = x.UDPOverStream.get();
            if(!x.ZeroRTT.is_undef())
                singleproxy["zero-rtt"] = x.ZeroRTT.get();
            if(x.KeepAliveInterval > 0)
                singleproxy["keep-alive-interval"] = x.KeepAliveInterval;
            if(!x.CongestionController.empty())
                singleproxy["congestion-controller"] = x.CongestionController;
            if(x.CWND > 0)
                singleproxy["cwnd"] = x.CWND;
            if(!x.BBRProfile.empty())
                singleproxy["bbr-profile"] = x.BBRProfile;
            if(x.RecvWindowConn > 0)
                singleproxy["recv-window-conn"] = x.RecvWindowConn;
            if(x.RecvWindow > 0)
                singleproxy["recv-window"] = x.RecvWindow;
            if(!x.DisableMtuDiscovery.is_undef())
                singleproxy["disable-mtu-discovery"] = x.DisableMtuDiscovery.get();
            if(x.MaxDatagramFrameSize > 0)
                singleproxy["max-datagram-frame-size"] = x.MaxDatagramFrameSize;
            if(x.MaxOpenStreams > 0)
                singleproxy["max-open-streams"] = x.MaxOpenStreams;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            if(!x.Up.empty())
                singleproxy["up"] = x.Up;
            if(!x.Down.empty())
                singleproxy["down"] = x.Down;
            break;
        case ProxyType::EasyTier:
            singleproxy["type"] = "easytier";
            if(!x.EasyTierNetworkName.empty())
                singleproxy["network-name"] = x.EasyTierNetworkName;
            if(!x.EasyTierNetworkSecret.empty())
                singleproxy["network-secret"] = x.EasyTierNetworkSecret;
            if(!x.EasyTierHostname.empty())
                singleproxy["hostname"] = x.EasyTierHostname;
            if(!x.EasyTierIPv4.empty())
                singleproxy["ipv4"] = x.EasyTierIPv4;
            if(!x.EasyTierDHCP.is_undef())
                singleproxy["dhcp"] = x.EasyTierDHCP.get();
            if(!x.EasyTierPeers.empty())
            {
                for(auto &item : x.EasyTierPeers)
                    singleproxy["peers"].push_back(item);
            }
            if(!x.EasyTierListeners.empty())
            {
                for(auto &item : x.EasyTierListeners)
                    singleproxy["listeners"].push_back(item);
            }
            if(!x.EasyTierNoListener.is_undef())
                singleproxy["no-listener"] = x.EasyTierNoListener.get();
            if(!x.EasyTierMappedListeners.empty())
            {
                for(auto &item : x.EasyTierMappedListeners)
                    singleproxy["mapped-listeners"].push_back(item);
            }
            if(!x.EasyTierExitNodes.empty())
            {
                for(auto &item : x.EasyTierExitNodes)
                    singleproxy["exit-nodes"].push_back(item);
            }
            if(!x.EasyTierProxyNetworks.empty())
            {
                for(auto &item : x.EasyTierProxyNetworks)
                    singleproxy["proxy-networks"].push_back(item);
            }
            if(!x.EasyTierInstanceName.empty())
                singleproxy["instance-name"] = x.EasyTierInstanceName;
            if(!x.EasyTierStateDir.empty())
                singleproxy["state-dir"] = x.EasyTierStateDir;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            if(!x.EasyTierAcceptDNS.is_undef())
                singleproxy["accept-dns"] = x.EasyTierAcceptDNS.get();
            if(!x.EasyTierEnableExitNode.is_undef())
                singleproxy["enable-exit-node"] = x.EasyTierEnableExitNode.get();
            if(!x.EasyTierEnableEncryption.is_undef())
                singleproxy["enable-encryption"] = x.EasyTierEnableEncryption.get();
            if(!x.EasyTierEncryptionAlgorithm.empty())
                singleproxy["encryption-algorithm"] = x.EasyTierEncryptionAlgorithm;
            if(!x.EasyTierPrivateMode.is_undef())
                singleproxy["private-mode"] = x.EasyTierPrivateMode.get();
            if(!x.EasyTierLatencyFirst.is_undef())
                singleproxy["latency-first"] = x.EasyTierLatencyFirst.get();
            if(!x.EasyTierDisableP2P.is_undef())
                singleproxy["disable-p2p"] = x.EasyTierDisableP2P.get();
            if(!x.EasyTierEnableKCPProxy.is_undef())
                singleproxy["enable-kcp-proxy"] = x.EasyTierEnableKCPProxy.get();
            if(!x.EasyTierDisableKCPInput.is_undef())
                singleproxy["disable-kcp-input"] = x.EasyTierDisableKCPInput.get();
            if(!x.EasyTierEnableQUICProxy.is_undef())
                singleproxy["enable-quic-proxy"] = x.EasyTierEnableQUICProxy.get();
            if(!x.EasyTierDisableQUICInput.is_undef())
                singleproxy["disable-quic-input"] = x.EasyTierDisableQUICInput.get();
            if(x.Mtu > 0)
                singleproxy["mtu"] = x.Mtu;
            if(!x.EasyTierTLDDNSZone.empty())
                singleproxy["tld-dns-zone"] = x.EasyTierTLDDNSZone;
            if(!x.EasyTierSecureMode.is_undef())
                singleproxy["secure-mode"] = x.EasyTierSecureMode.get();
            if(!x.EasyTierLocalPrivateKey.empty())
                singleproxy["local-private-key"] = x.EasyTierLocalPrivateKey;
            if(!x.EasyTierLocalPublicKey.empty())
                singleproxy["local-public-key"] = x.EasyTierLocalPublicKey;
            if(!tfo.is_undef())
                singleproxy["tfo"] = tfo.get();
            if(!x.MPTCP.is_undef())
                singleproxy["mptcp"] = x.MPTCP.get();
            if(!x.InterfaceName.empty())
                singleproxy["interface-name"] = x.InterfaceName;
            if(x.RoutingMark > 0)
                singleproxy["routing-mark"] = x.RoutingMark;
            if(!x.IPVersion.empty())
                singleproxy["ip-version"] = x.IPVersion;
            break;
        default:
            continue;
        }

        // UDP is not supported yet in clash using snell
        // sees in https://dreamacro.github.io/clash/configuration/outbound.html#snell
        if(!udp.is_undef() && x.Type != ProxyType::Snell && x.Type != ProxyType::TUIC)
            singleproxy["udp"] = udp.get();
        if(!clashR && !x.UnderlyingProxy.empty())
            singleproxy["dialer-proxy"] = x.UnderlyingProxy;
        if(!tfo.is_undef())
        {
            // mihomo's naive/tsubasa outbounds follow BasicOption and spell it "tfo".
            if(x.Type == ProxyType::Naive || x.Type == ProxyType::Tsubasa)
                singleproxy["tfo"] = tfo.get();
            else
                singleproxy["fast-open"] = tfo.get();
        }
        if(!x.NameCertVerify.empty() && x.Type != ProxyType::Naive)
            singleproxy["name-cert-verify"] = x.NameCertVerify;
        if(proxy_block)
            singleproxy.SetStyle(YAML::EmitterStyle::Block);
        else
            singleproxy.SetStyle(YAML::EmitterStyle::Flow);
        proxies.push_back(singleproxy);
        remarks_list.emplace_back(x.Remark);
        nodelist.emplace_back(x);
    }

    if(proxy_compact)
        proxies.SetStyle(YAML::EmitterStyle::Flow);

    if(ext.nodelist)
    {
        YAML::Node provider;
        provider["proxies"] = proxies;
        yamlnode.reset(provider);
        return;
    }

    if(ext.clash_new_field_name)
        yamlnode["proxies"] = proxies;
    else
        yamlnode["Proxy"] = proxies;

    // Collect icons of existing policy groups in the base config, so that a group
    // regenerated under the same name keeps its icon (previously icons were dropped).
    std::map<std::string, std::string> original_group_icons;
    for(const char *section_name : {"proxy-groups", "Proxy Group"})
    {
        YAML::Node groups = yamlnode[section_name];
        if(!groups || !groups.IsSequence())
            continue;
        for(auto group : groups)
        {
            if(!group.IsMap() || !group["name"] || !group["name"].IsScalar())
                continue;
            std::string icon;
            if(group["icon"] && group["icon"].IsScalar())
                icon = group["icon"].as<std::string>();
            else if(group["icon-url"] && group["icon-url"].IsScalar())
                icon = group["icon-url"].as<std::string>();
            else if(group["img-url"] && group["img-url"].IsScalar())
                icon = group["img-url"].as<std::string>();
            icon = group_icon::normalize(icon);
            std::string name = group["name"].as<std::string>();
            if(!icon.empty() && original_group_icons.find(name) == original_group_icons.end())
                original_group_icons[name] = std::move(icon);
        }
    }

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        YAML::Node singlegroup;
        string_array filtered_nodelist;

        singlegroup["name"] = x.Name;
        if (x.Type == ProxyGroupType::Smart)
            singlegroup["type"] = "url-test";
        else
            singlegroup["type"] = x.TypeStr();
        std::string icon_url = x.Icon;
        if(icon_url.empty())
        {
            auto icon_iter = original_group_icons.find(x.Name);
            if(icon_iter != original_group_icons.end())
                icon_url = icon_iter->second;
        }
        if(!icon_url.empty())
            singlegroup["icon"] = icon_url;

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::Relay:
            break;
        case ProxyGroupType::LoadBalance:
            singlegroup["strategy"] = x.StrategyStr();
            if(!x.Lazy.is_undef())
                singlegroup["lazy"] = x.Lazy.get();
            singlegroup["url"] = x.Url;
            if(x.Interval > 0)
                singlegroup["interval"] = x.Interval;
            [[fallthrough]];
        case ProxyGroupType::Smart:
            [[fallthrough]];
        case ProxyGroupType::URLTest:
            if(!x.Lazy.is_undef())
                singlegroup["lazy"] = x.Lazy.get();
            [[fallthrough]];
        case ProxyGroupType::Fallback:
            singlegroup["url"] = x.Url;
            if(x.Interval > 0)
                singlegroup["interval"] = x.Interval;
            if(x.Tolerance > 0)
                singlegroup["tolerance"] = x.Tolerance;
            break;
        default:
            continue;
        }
        if(!x.DisableUdp.is_undef())
            singlegroup["disable-udp"] = x.DisableUdp.get();

        for(const auto& y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if(!x.UsingProvider.empty())
            singlegroup["use"] = x.UsingProvider;
        else
        {
            if(filtered_nodelist.empty())
                filtered_nodelist.emplace_back("DIRECT");
        }
        if(!filtered_nodelist.empty())
            singlegroup["proxies"] = filtered_nodelist;
        if(group_block)
            singlegroup.SetStyle(YAML::EmitterStyle::Block);
        else
            singlegroup.SetStyle(YAML::EmitterStyle::Flow);

        bool replace_flag = false;
        for(auto && original_group : original_groups)
        {
            if(original_group["name"].as<std::string>() == x.Name)
            {
                original_group.reset(singlegroup);
                replace_flag = true;
                break;
            }
        }
        if(!replace_flag)
            original_groups.push_back(singlegroup);
    }

    if(group_compact)
        original_groups.SetStyle(YAML::EmitterStyle::Flow);

    if(ext.clash_new_field_name)
    {
        if (original_groups.size() > 0)
            yamlnode["proxy-groups"] = original_groups;
        else
            yamlnode.remove("proxy-groups");
    }
    else
    {
        if (original_groups.size() > 0)
            yamlnode["Proxy Group"] = original_groups;
        else
            yamlnode.remove("Proxy Group");
    }
}

std::string formatterShortId(std::string input) {
    std::string target = "short-id:";
    size_t startPos = input.find(target);
    while (startPos != std::string::npos) {
        // 查找对应实例的结束位置（取最近的 ',' '\n' 或 '}'）
        size_t valueStart = startPos + target.length();
        size_t endComma = input.find(",", valueStart);
        size_t endBrace = input.find("}", valueStart);
        size_t endNewline = input.find("\n", valueStart);
        size_t endPos = std::min({endComma, endBrace, endNewline});
        if (endPos != std::string::npos) {
            // 提取原始id
            std::string originalId = input.substr(valueStart, endPos - valueStart);
            // 去除原始id中的空格
            originalId.erase(remove_if(originalId.begin(), originalId.end(), ::isspace), originalId.end());
            // 若已被引号包裹则不再添加（yaml-cpp对纯数字等会自动加引号）
            std::string modifiedId;
            if (!originalId.empty() && originalId.front() == '"' && originalId.back() == '"')
                modifiedId = " " + originalId + " ";
            else
                modifiedId = " \"" + originalId + "\" ";
            // 替换原始id为修改后的id
            input.replace(valueStart, endPos - valueStart, modifiedId);
        }
        // 继续查找下一个实例
        startPos = input.find(target, startPos + 1);
    }
    return input;
}

std::string proxyToClash(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, bool clashR, extra_settings &ext)
{
    YAML::Node yamlnode;

    try
    {
        yamlnode = YAML::Load(base_conf);
    }
    catch (std::exception &e)
    {
        writeLog(0, std::string("Clash base loader failed with error: ") + e.what(), LOG_LEVEL_ERROR);
        return "";
    }

    proxyToClash(nodes, yamlnode, extra_proxy_group, clashR, ext);

    if(ext.nodelist)
        return formatterShortId(YAML::Dump(yamlnode));

    /*
    if(ext.enable_rule_generator)
        rulesetToClash(yamlnode, ruleset_content_array, ext.overwrite_original_rules, ext.clash_new_field_name);

    return YAML::Dump(yamlnode);
    */
    if(!ext.enable_rule_generator)
        return formatterShortId(YAML::Dump(yamlnode));

    if(!ext.managed_config_prefix.empty() || ext.clash_script)
    {
        if(yamlnode["mode"].IsDefined())
        {
            if(ext.clash_new_field_name)
                yamlnode["mode"] = ext.clash_script ? "script" : "rule";
            else
                yamlnode["mode"] = ext.clash_script ? "Script" : "Rule";
        }

        renderClashScript(yamlnode, ruleset_content_array, ext.managed_config_prefix, ext.clash_script, ext.overwrite_original_rules, ext.use_domain_set);
        return formatterShortId(YAML::Dump(yamlnode));
    }

    std::string output_content = rulesetToClashStr(yamlnode, ruleset_content_array, ext.overwrite_original_rules, ext.clash_new_field_name);
    output_content.insert(0, YAML::Dump(yamlnode));
    //rulesetToClash(yamlnode, ruleset_content_array, ext.overwrite_original_rules, ext.clash_new_field_name);
    //std::string output_content = YAML::Dump(yamlnode);
    output_content = replaceAllDistinct(output_content, "!<str> ", "");

    return formatterShortId(std::move(output_content));
}

// peer = (public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, allowed-ips = "0.0.0.0/0, ::/0", endpoint = engage.cloudflareclient.com:2408, client-id = 139/184/125),(public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, endpoint = engage.cloudflareclient.com:2408)
// Loon's peer record: {public-key="...",preshared-key="...",reserved=[1,2,3],allowed-ips="...",endpoint=host:port}
static std::string generateLoonPeer(const Proxy &node)
{
    std::string result = "public-key=\"" + node.PublicKey + "\"";
    if(!node.PreSharedKey.empty())
        result += ",preshared-key=\"" + node.PreSharedKey + "\"";
    std::string reserved = node.ClientId;
    if(reserved.empty() && !node.Reserved.empty())
        reserved = join(node.Reserved, ",");
    if(!reserved.empty())
        result += ",reserved=[" + reserved + "]";
    if(!node.AllowedIPs.empty())
        result += ",allowed-ips=\"" + node.AllowedIPs + "\"";
    result += ",endpoint=" + node.Hostname + ":" + std::to_string(node.Port);
    return result;
}

std::string generatePeer(Proxy &node, bool client_id_as_reserved = false)
{
    std::string result;
    result += "public-key = " + node.PublicKey;
    result += ", endpoint = " + node.Hostname + ":" + std::to_string(node.Port);
    if(!node.PreSharedKey.empty())
        result += ", preshared-key = " + node.PreSharedKey;
    if(!node.AllowedIPs.empty())
        result += ", allowed-ips = \"" + node.AllowedIPs + "\"";
    if(node.KeepAlive > 0)
        result += ", keepalive = " + std::to_string(node.KeepAlive);
    if(!node.ClientId.empty())
    {
        if(client_id_as_reserved)
            result += ", reserved = [" + node.ClientId + "]";
        else
            result += ", client-id = " + node.ClientId;
    }
    return result;
}

std::string proxyToSurge(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, int surge_ver, extra_settings &ext)
{
    INIReader ini;
    std::string output_nodelist;
    std::vector<Proxy> nodelist;
    unsigned short local_port = 1080;
    string_array remarks_list;

    ini.store_any_line = true;
    // filter out sections that requires direct-save
    ini.add_direct_save_section("General");
    ini.add_direct_save_section("Replica");
    ini.add_direct_save_section("Rule");
    ini.add_direct_save_section("MITM");
    ini.add_direct_save_section("Script");
    ini.add_direct_save_section("Host");
    ini.add_direct_save_section("URL Rewrite");
    ini.add_direct_save_section("Header Rewrite");
    if(ini.parse(base_conf) != 0 && !ext.nodelist)
    {
        writeLog(0, "Surge base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    ini.set_current_section("Proxy");
    ini.erase_section();
    ini.set("{NONAME}", "DIRECT = direct");

    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }

        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, &sni = x.ServerName, &username = x.Username, &password = x.Password, &method = x.EncryptMethod, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &edge = x.Edge, &path = x.Path, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &plugin = x.Plugin, &pluginopts = x.PluginOption, &underlying_proxy = x.UnderlyingProxy;
        std::string port = std::to_string(x.Port);
        bool &tlssecure = x.TLSSecure;

        tribool udp = ext.udp, tfo = ext.tfo, scv = ext.skip_cert_verify, tls13 = ext.tls13;
        udp.define(x.UDP);
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);
        tls13.define(x.TLS13);

        std::string proxy, section, real_section;
        string_array args, headers;

        std::stringstream ss;
        switch (x.Type)
        {
        case ProxyType::Shadowsocks:
            proxy = "ss, " + hostname + ", " + port + ", encrypt-method=" + method + ", password=" + password;
            if(!plugin.empty())
            {
                switch(hash_(plugin))
                {
                case "simple-obfs"_hash:
                case "obfs-local"_hash:
                    if(!pluginopts.empty())
                        proxy += "," + replaceAllDistinct(pluginopts, ";", ",");
                    break;
                case "shadow-tls"_hash:
                    break; // spelled as shadow-tls-* companion parameters below
                default:
                    continue;
                }
            }
            appendShadowTlsOptions(proxy, x, true);
            if(x.UDPPort > 0 && x.UDPPort != x.Port)
                proxy += ", udp-port=" + std::to_string(x.UDPPort);
            break;
        case ProxyType::VMess:
            if(surge_ver < 4 && surge_ver != -3)
                continue;
            // ws-http-upgrade requires iOS 6.0.0+ / Mac 6.12.0+
            if(!x.V2rayHttpUpgrade.is_undef() && x.V2rayHttpUpgrade.get() && surge_ver < 6 && surge_ver != -3)
                continue;
            proxy = "vmess, " + hostname + ", " + port + ", username=" + id;
            if(surge_ver == -3)
            {
                if(!udp.is_undef())
                    proxy += ", udp-relay=" + udp.get_str();
                udp = tribool();
            }
            switch(hash_(transproto))
            {
            case "tcp"_hash:
                break;
            case "ws"_hash:
                proxy += ", ws=true, ws-path=" + (path.empty() ? "/" : path);
                if(!host.empty())
                    headers.push_back("Host:" + host);
                if(!edge.empty())
                    headers.push_back("Edge:" + edge);
                if(!headers.empty())
                    proxy += ", ws-headers=" + join(headers, "|");
                if(!x.V2rayHttpUpgrade.is_undef() && x.V2rayHttpUpgrade.get())
                    proxy += ", ws-http-upgrade=true";
                break;
            default:
                continue;
            }
            proxy += ", tls=" + std::string(tlssecure ? "true" : "false");
            if(tlssecure && !scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            if(tlssecure)
            {
                if(!x.ServerName.empty())
                    proxy += ", sni=" + x.ServerName;
                else if(!x.SNI.empty())
                    proxy += ", sni=" + x.SNI;
                else if(!host.empty())
                    proxy += ", sni=" + host;
                else
                    proxy += ", sni=" + hostname;
            }
            proxy += ", vmess-aead=" + std::string(x.AlterId == 0 ? "true" : "false");
            if(tlssecure && !x.Fingerprint.empty())
                proxy += ", server-cert-fingerprint-sha256=" + x.Fingerprint;
            if(tlssecure && !x.NameCertVerify.empty())
                proxy += ", server-cert-verify-name=" + x.NameCertVerify;
            if(tlssecure && !tls13.is_undef())
                proxy += ", tls13=" + std::string(tls13 ? "true" : "false");
            if(tlssecure)
                appendSurgeTlsExtras(proxy, x);
            appendShadowTlsOptions(proxy, x, true);
            break;
        case ProxyType::ShadowsocksR:
            if(ext.surge_ssr_path.empty() || surge_ver < 4)
                continue;
            proxy = "external, exec=\"" + ext.surge_ssr_path + "\", args=\"";
            args = {"-l", std::to_string(local_port), "-s", hostname, "-p", port, "-m", method, "-k", password, "-o", obfs, "-O", protocol};
            if(!obfsparam.empty())
            {
                args.emplace_back("-g");
                args.emplace_back(std::move(obfsparam));
            }
            if(!protoparam.empty())
            {
                args.emplace_back("-G");
                args.emplace_back(std::move(protoparam));
            }
            proxy += join(args, "\", args=\"");
            proxy += "\", local-port=" + std::to_string(local_port);
            if(isIPv4(hostname) || isIPv6(hostname))
                proxy += ", addresses=" + hostname;
            else if(global.surgeResolveHostname)
                proxy += ", addresses=" + hostnameToIPAddr(hostname);
            local_port++;
            break;
        case ProxyType::SOCKS5:
            proxy = (surge_ver == -3 && tlssecure) ? "socks5-tls, " : "socks5, ";
            proxy += hostname + ", " + port;
            if(surge_ver == -3)
            {
                if(!username.empty())
                    proxy += ", " + username;
                if(!password.empty())
                    proxy += ", " + password;
            }
            else
            {
                if(!username.empty())
                    proxy += ", username=" + username;
                if(!password.empty())
                    proxy += ", password=" + password;
            }
            if(surge_ver == -3 ? tlssecure && !scv.is_undef() : !scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            if(surge_ver == -3 && tlssecure && !sni.empty())
                proxy += ", sni=" + sni;
            if(surge_ver == -3 && tlssecure && !x.Fingerprint.empty())
                proxy += ", server-cert-fingerprint-sha256=" + x.Fingerprint;
            if(surge_ver == -3 && tlssecure && !x.NameCertVerify.empty())
                proxy += ", server-cert-verify-name=" + x.NameCertVerify;
            if(tlssecure)
                appendSurgeTlsExtras(proxy, x);
            appendShadowTlsOptions(proxy, x, true);
            break;
        case ProxyType::HTTPS:
            if(surge_ver == -3)
            {
                proxy = "https, " + hostname + ", " + port;
                if(!username.empty())
                    proxy += ", " + username;
                if(!password.empty())
                    proxy += ", " + password;
                if(!scv.is_undef())
                    proxy += ", skip-cert-verify=" + scv.get_str();
                if(!sni.empty())
                    proxy += ", sni=" + sni;
                if(!x.Fingerprint.empty())
                    proxy += ", server-cert-fingerprint-sha256=" + x.Fingerprint;
                if(!x.NameCertVerify.empty())
                    proxy += ", server-cert-verify-name=" + x.NameCertVerify;
                appendSurgeTlsExtras(proxy, x);
                appendShadowTlsOptions(proxy, x, true);
                break;
            }
            [[fallthrough]];
        case ProxyType::HTTP:
            if(surge_ver == -3)
            {
                proxy = "http, " + hostname + ", " + port;
                if(!username.empty())
                    proxy += ", " + username;
                if(!password.empty())
                    proxy += ", " + password;
            }
            else
            {
                proxy = std::string(tlssecure ? "https, " : "http, ") + hostname + ", " + port;
                if(!username.empty())
                    proxy += ", username=" + username;
                if(!password.empty())
                    proxy += ", password=" + password;
                if(!scv.is_undef())
                    proxy += ", skip-cert-verify=" + scv.get_str();
                if(tlssecure && !x.NameCertVerify.empty())
                    proxy += ", server-cert-verify-name=" + x.NameCertVerify;
                if(!x.AlwaysUseConnect.is_undef())
                    proxy += ", always-use-connect=" + std::string(x.AlwaysUseConnect.get() ? "true" : "false");
                if(!x.CustomHeaders.empty())
                    proxy += ", headers=" + x.CustomHeaders;
                if(x.MaxStreams > 0)
                    proxy += ", max-streams=" + std::to_string(x.MaxStreams);
                if(tlssecure)
                    appendSurgeTlsExtras(proxy, x);
            }
            appendShadowTlsOptions(proxy, x, true);
            break;
        case ProxyType::H2Connect:
            // Surge h2-connect requires Mac 6.6.0+; always TLS, so no tls= flag
            if(surge_ver < 6 && surge_ver != -3)
                continue;
            proxy = "h2-connect, " + hostname + ", " + port;
            if(!username.empty())
                proxy += ", username=" + username;
            if(!password.empty())
                proxy += ", password=" + password;
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            if(!sni.empty())
                proxy += ", sni=" + sni;
            else if(!host.empty())
                proxy += ", sni=" + host;
            if(!x.Fingerprint.empty())
                proxy += ", server-cert-fingerprint-sha256=" + x.Fingerprint;
            if(!x.NameCertVerify.empty())
                proxy += ", server-cert-verify-name=" + x.NameCertVerify;
            if(!x.AlpnList.empty())
                proxy += ", alpn=" + (x.AlpnList.size() > 1 ? "\"" + join(x.AlpnList, ",") + "\"" : x.AlpnList.front());
            if(!x.CustomHeaders.empty())
                proxy += ", headers=" + x.CustomHeaders;
            if(x.MaxStreams > 0)
                proxy += ", max-streams=" + std::to_string(x.MaxStreams);
            appendSurgeTlsExtras(proxy, x);
            appendShadowTlsOptions(proxy, x, true);
            break;
        case ProxyType::Trojan:
            if(surge_ver < 4 && surge_ver != -3)
                continue;
            // ws-http-upgrade requires iOS 6.0.0+ / Mac 6.12.0+
            if(!x.V2rayHttpUpgrade.is_undef() && x.V2rayHttpUpgrade.get() && surge_ver < 6 && surge_ver != -3)
                continue;
            proxy = "trojan, " + hostname + ", " + port + ", password=" + password;
            if(x.SnellVersion != 0 && surge_ver != -3)
                proxy += ", version=" + std::to_string(x.SnellVersion);
            if(surge_ver == -3 && !udp.is_undef())
            {
                proxy += ", udp-relay=" + udp.get_str();
                udp = tribool();
            }
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            if(!sni.empty())
                proxy += ", sni=" + sni;
            else if(!host.empty())
                proxy += ", sni=" + host;
            if (transproto == "ws") {
                proxy += ", ws=true, ws-path=" + (path.empty() ? "/" : path);
                if (!host.empty())
                    headers.push_back("Host:" + host);
                if (!headers.empty())
                    proxy += ", ws-headers=" + join(headers, "|");
                if(!x.V2rayHttpUpgrade.is_undef() && x.V2rayHttpUpgrade.get())
                    proxy += ", ws-http-upgrade=true";
            }
            if(!x.Fingerprint.empty())
                proxy += ", server-cert-fingerprint-sha256=" + x.Fingerprint;
            if(!x.NameCertVerify.empty())
                proxy += ", server-cert-verify-name=" + x.NameCertVerify;
            appendSurgeTlsExtras(proxy, x);
            appendShadowTlsOptions(proxy, x, true);
            break;
        case ProxyType::Snell:
            proxy = "snell, " + hostname + ", " + port + ", psk=" + password;
            if(surge_ver == -3 && !udp.is_undef())
            {
                proxy += ", udp-relay=" + udp.get_str();
                udp = tribool();
            }
            if(x.SnellVersion != 0)
                proxy += ", version=" + std::to_string(x.SnellVersion);
            if(x.SnellVersion >= 4 && !x.Reuse.is_undef())
                proxy += ", reuse=" + x.Reuse.get_str();
            if(x.SnellVersion == 6 && !x.SnellMode.empty())
                proxy += ", mode=" + x.SnellMode;
            if(x.UDPPort > 0 && x.UDPPort != x.Port)
                proxy += ", udp-port=" + std::to_string(x.UDPPort);
            // shadow-tls arrives as OBFS=shadow-tls or as an ObfsPassword (obfs-opts / shadow-tls-password key);
            // restls also stores its password in ObfsPassword but carries a version-hint
            if(obfs == "shadow-tls" || (!x.ObfsPassword.empty() && x.ObfsVersionHint.empty()))
            {
                // surge takes shadow-tls as companion parameters instead of obfs=
                appendShadowTlsOptions(proxy, x, true);
            }
            else if(!obfs.empty())
            {
                // simple-obfs: v1-v3 accept http/tls, v4 and v5 accept http only, v6 dropped it
                bool obfs_supported;
                if(x.SnellVersion >= 6)
                    obfs_supported = false;
                else if(x.SnellVersion >= 4)
                    obfs_supported = obfs == "http";
                else
                    obfs_supported = obfs == "http" || obfs == "tls";
                if(obfs_supported)
                {
                    proxy += ", obfs=" + obfs;
                    if(!host.empty())
                        proxy += ", obfs-host=" + host;
                    if(obfs == "http" && !path.empty())
                        proxy += ", obfs-uri=" + path;
                }
            }
            break;
        case ProxyType::WireGuard:
            if(surge_ver < 4 && surge_ver != -3)
                continue;
            ss << std::hex << hash_(x.Remark);
            section = ss.str().substr(0, 5);
            real_section = "WireGuard " + section;
            proxy = "wireguard, section-name=" + section;
            if(!x.TestUrl.empty() && surge_ver != -3)
                proxy += ", test-url=" + x.TestUrl;
            ini.set(real_section, "private-key", x.PrivateKey);
            ini.set(real_section, "self-ip", x.SelfIP);
            if(!x.SelfIPv6.empty())
                ini.set(real_section, "self-ip-v6", x.SelfIPv6);
            if(!x.DnsServers.empty())
                ini.set(real_section, "dns-server", join(x.DnsServers, ","));
            if(x.Mtu > 0)
                ini.set(real_section, "mtu", std::to_string(x.Mtu));
            if(!x.PreferIPv6.is_undef() && surge_ver != -3)
                ini.set(real_section, "prefer-ipv6", x.PreferIPv6.get() ? "true" : "false");
            ini.set(real_section, "peer", "(" + generatePeer(x) + ")");
            if(x.TestTimeout > 0 && surge_ver != -3)
                proxy += ", test-timeout=" + std::to_string(x.TestTimeout);
            break;
        case ProxyType::Hysteria2:
            if(surge_ver < 5 && surge_ver != -3)
                continue;
            proxy = "hysteria2, " + hostname + ", " + port + ", password=" + password;
            if(x.DownSpeed)
                proxy += ", download-bandwidth=" + std::to_string(x.DownSpeed);
            else if(!x.Down.empty())
                proxy += ", download-bandwidth=" + x.Down;
            if(x.UpSpeed)
                proxy += ", upload-bandwidth=" + std::to_string(x.UpSpeed);
            else if(!x.Up.empty())
                proxy += ", upload-bandwidth=" + x.Up;
            if(!x.Ports.empty() && x.Ports != port)
                proxy += ", port-hopping=\"" + x.Ports + "\"";
            if(x.HopInterval)
                proxy += ", port-hopping-interval=" + std::to_string(x.HopInterval);
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            if(!x.Fingerprint.empty())
                proxy += ",server-cert-fingerprint-sha256=" + x.Fingerprint;
            if(!x.NameCertVerify.empty())
                proxy += ",server-cert-verify-name=" + x.NameCertVerify;
            if(!x.SNI.empty())
                proxy += ",sni=" + x.SNI;
            else if(!x.ServerName.empty())
                proxy += ",sni=" + x.ServerName;
            if(toLower(x.OBFS) == "salamander" && !x.OBFSParam.empty())
                proxy += ",salamander-password=" + x.OBFSParam;
            if(!x.GeckoPassword.empty() && surge_ver != -3)
                proxy += ",gecko-password=" + x.GeckoPassword;
            break;
        case ProxyType::TUIC:
            if(surge_ver < 5 && surge_ver != -3)
                continue;
            if(surge_ver == -3 && (x.TuicVersion == 4 || (!x.AuthStr.empty() && x.UUID.empty())))
                continue; // Surfboard only supports TUIC v5
            if(x.TuicVersion == 4 || (!x.AuthStr.empty() && x.UUID.empty()))
            {
                proxy = "tuic, " + hostname + ", " + port + ", token=" + (x.AuthStr.empty() ? password : x.AuthStr);
            }
            else
            {
                proxy = "tuic-v5, " + hostname + ", " + port + ", password=" + password;
                if(!x.UUID.empty())
                    proxy += ",uuid=" + x.UUID;
            }
            if(!x.SNI.empty())
                proxy += ",sni=" + x.SNI;
            else if(!x.ServerName.empty())
                proxy += ",sni=" + x.ServerName;
            if(!x.Alpn.empty())
                proxy += ",alpn=" + x.Alpn;
            else if(!x.AlpnList.empty())
                proxy += ",alpn=" + x.AlpnList.front();
            if(!x.CongestionController.empty())
                proxy += ",congestion-controller=" + x.CongestionController;
            if(!x.Ports.empty() && x.Ports != port)
                proxy += ",port-hopping=\"" + x.Ports + "\"";
            if(x.HopInterval)
                proxy += ",port-hopping-interval=" + std::to_string(x.HopInterval);
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + scv.get_str();
            if(!x.NameCertVerify.empty())
                proxy += ",server-cert-verify-name=" + x.NameCertVerify;
            break;
        case ProxyType::AnyTLS:
            if(surge_ver < 5 && surge_ver != -3)
                continue;
            if(surge_ver == -3)
            {
                proxy = "anytls, " + hostname + ", " + port + ", " + password;
                if(!scv.is_undef())
                    proxy += ", skip-cert-verify=" + scv.get_str();
                if(!x.SNI.empty())
                    proxy += ", sni=" + x.SNI;
                else if(!x.ServerName.empty())
                    proxy += ", sni=" + x.ServerName;
                if(!x.Fingerprint.empty())
                    proxy += ", server-cert-fingerprint-sha256=" + x.Fingerprint;
                if(!x.NameCertVerify.empty())
                    proxy += ", server-cert-verify-name=" + x.NameCertVerify;
                if(!x.Reuse.is_undef())
                    proxy += ", reuse=" + x.Reuse.get_str();
                appendSurgeTlsExtras(proxy, x);
            }
            else
            {
                proxy = "anytls, " + hostname + ", " + port + ", password=" + password;
                if(!x.SNI.empty())
                    proxy += ", sni=" + x.SNI;
                else if(!x.ServerName.empty())
                    proxy += ", sni=" + x.ServerName;
                if(!x.AlpnList.empty())
                    proxy += ", alpn=" + (x.AlpnList.size() > 1 ? "\"" + join(x.AlpnList, ",") + "\"" : x.AlpnList.front());
                if(!x.Fingerprint.empty())
                    proxy += ", server-cert-fingerprint-sha256=" + x.Fingerprint;
                if(!x.NameCertVerify.empty())
                    proxy += ", server-cert-verify-name=" + x.NameCertVerify;
                if(!x.IPVersion.empty())
                    proxy += ", ip-version=" + x.IPVersion;
                if(!tls13.is_undef())
                    proxy += ", tls13=" + tls13.get_str();
                if(!scv.is_undef())
                    proxy += ", skip-cert-verify=" + scv.get_str();
                if(!x.Reuse.is_undef())
                    proxy += ", reuse=" + x.Reuse.get_str();
                appendSurgeTlsExtras(proxy, x);
            }
            appendShadowTlsOptions(proxy, x, true);
            break;
        case ProxyType::Masque:
            if(surge_ver < 5 && surge_ver != -3)
                continue;
            // Surge masque is RFC 9298 (user/pass auth), incompatible with mihomo's WARP-style masque (private-key based)
            if(!x.PrivateKey.empty() || !x.PublicKey.empty())
                continue;
            proxy = "masque, " + hostname + ", " + port;
            if(!username.empty())
                proxy += ", username=" + username;
            if(!password.empty())
                proxy += ", password=" + password;
            if(!x.Ports.empty() && x.Ports != port)
                proxy += ", port-hopping=\"" + x.Ports + "\"";
            if(x.HopInterval)
                proxy += ", port-hopping-interval=" + std::to_string(x.HopInterval);
            if(!x.SNI.empty())
                proxy += ", sni=" + x.SNI;
            if(!x.AlpnList.empty())
                proxy += ", alpn=" + (x.AlpnList.size() > 1 ? "\"" + join(x.AlpnList, ",") + "\"" : x.AlpnList.front());
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            if(!x.NameCertVerify.empty())
                proxy += ", server-cert-verify-name=" + x.NameCertVerify;
            break;
        case ProxyType::TrustTunnel:
            if(surge_ver < 5 && surge_ver != -3)
                continue;
            proxy = "trust-tunnel, " + hostname + ", " + port;
            if(!username.empty())
                proxy += ", user=" + username;
            if(!password.empty())
                proxy += ", password=" + password;
            if(!x.SNI.empty())
                proxy += ", sni=" + x.SNI;
            else if(!x.ServerName.empty())
                proxy += ", sni=" + x.ServerName;
            if(!x.AlpnList.empty())
                proxy += ", alpn=" + (x.AlpnList.size() > 1 ? "\"" + join(x.AlpnList, ",") + "\"" : x.AlpnList.front());
            appendSurgeTlsExtras(proxy, x);
            appendShadowTlsOptions(proxy, x, true);
            if(!x.HealthCheck.is_undef())
                proxy += ", health-check=" + std::string(x.HealthCheck.get() ? "true" : "false");
            if(!x.QUIC.is_undef())
                proxy += ", quic=" + std::string(x.QUIC.get() ? "true" : "false");
            if(!x.H3.is_undef())
                proxy += ", h3=" + std::string(x.H3.get() ? "true" : "false");
            if(x.GrpcMaxStreams > 0)
                proxy += ", max-streams=" + std::to_string(x.GrpcMaxStreams);
            if(!x.CustomHeaders.empty())
                proxy += ", headers=" + x.CustomHeaders;
            if(!x.CongestionController.empty())
                proxy += ", congestion-controller=" + x.CongestionController;
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            if(!x.NameCertVerify.empty())
                proxy += ", server-cert-verify-name=" + x.NameCertVerify;
            break;
        case ProxyType::SSH:
            if(surge_ver < 5 && surge_ver != -3)
                continue;
            proxy = "ssh, " + hostname + ", " + port;
            if(!username.empty())
                proxy += ", username=" + username;
            if(!password.empty())
                proxy += ", password=" + password;
            if(!x.SSHPrivateKey.empty())
                proxy += ", private-key=\"" + x.SSHPrivateKey + "\"";
            break;
        case ProxyType::VLESS:
            // Surge VLESS requires iOS 6.0.0+ / Mac 6.12.0+; the mKCP transport is not supported
            if(surge_ver < 6 && surge_ver != -3)
                continue;
            proxy = "vless, " + hostname + ", " + port + ", username=" + (x.UUID.empty() ? id : x.UUID);
            switch(hash_(transproto))
            {
            case "tcp"_hash:
            case "raw"_hash:
                break;
            case "ws"_hash:
                proxy += ", ws=true, ws-path=" + (path.empty() ? "/" : path);
                if(!host.empty())
                    headers.push_back("Host:" + host);
                if(!edge.empty())
                    headers.push_back("Edge:" + edge);
                appendEncodedHeaders(x.WsHeadersMap, headers, !host.empty(), !edge.empty());
                if(!headers.empty())
                {
                    std::string ws_headers = join(headers, "|");
                    if(ws_headers.find(',') != std::string::npos)
                        ws_headers = "\"" + ws_headers + "\"";
                    proxy += ", ws-headers=" + ws_headers;
                }
                if(!x.V2rayHttpUpgrade.is_undef() && x.V2rayHttpUpgrade.get())
                    proxy += ", ws-http-upgrade=true";
                break;
            case "grpc"_hash:
                proxy += ", grpc=true";
                if(!x.GrpcServiceName.empty())
                    proxy += ", grpc-service-name=" + urlDecode(x.GrpcServiceName);
                else if(!path.empty())
                    proxy += ", grpc-service-name=" + urlDecode(path);
                if(!x.GRPCMode.empty() && x.GRPCMode != "gun")
                    proxy += ", grpc-mode=" + x.GRPCMode;
                // grpc-authority defaults to sni, so only emit it when it differs
                if(!host.empty() && host != x.SNI && host != x.ServerName)
                    proxy += ", grpc-authority=" + host;
                break;
            case "xhttp"_hash:
                proxy += ", xhttp=true";
                proxy += ", xhttp-path=" + (path.empty() ? "/" : path);
                if(!host.empty())
                    proxy += ", xhttp-host=" + host;
                if(!x.GRPCMode.empty())
                    proxy += ", xhttp-mode=" + x.GRPCMode;
                appendEncodedHeaders(x.XHTTPHeaders, headers, true, false);
                if(!headers.empty())
                {
                    std::string xhttp_headers = join(headers, "|");
                    if(xhttp_headers.find(',') != std::string::npos)
                        xhttp_headers = "\"" + xhttp_headers + "\"";
                    proxy += ", xhttp-headers=" + xhttp_headers;
                }
                if(!x.XHTTPXPaddingBytes.empty())
                    proxy += ", xhttp-padding-bytes=" + x.XHTTPXPaddingBytes;
                if(!x.XHTTPXPaddingObfsMode.is_undef())
                    proxy += ", xhttp-padding-obfs=" + x.XHTTPXPaddingObfsMode.get_str();
                if(!x.XHTTPXPaddingKey.empty())
                    proxy += ", xhttp-padding-key=" + x.XHTTPXPaddingKey;
                if(!x.XHTTPXPaddingHeader.empty())
                    proxy += ", xhttp-padding-header=" + x.XHTTPXPaddingHeader;
                if(!x.XHTTPXPaddingPlacement.empty())
                    proxy += ", xhttp-padding-placement=" + x.XHTTPXPaddingPlacement;
                if(!x.XHTTPXPaddingMethod.empty())
                    proxy += ", xhttp-padding-method=" + x.XHTTPXPaddingMethod;
                if(!x.XHTTPUplinkHTTPMethod.empty())
                    proxy += ", xhttp-uplink-method=" + x.XHTTPUplinkHTTPMethod;
                if(!x.XHTTPSessionPlacement.empty())
                    proxy += ", xhttp-session-placement=" + x.XHTTPSessionPlacement;
                if(!x.XHTTPSessionKey.empty())
                    proxy += ", xhttp-session-key=" + x.XHTTPSessionKey;
                if(!x.XHTTPSessionTable.empty())
                    proxy += ", xhttp-session-table=" + x.XHTTPSessionTable;
                if(!x.XHTTPSessionLength.empty())
                    proxy += ", xhttp-session-length=" + x.XHTTPSessionLength;
                if(!x.XHTTPSeqPlacement.empty())
                    proxy += ", xhttp-seq-placement=" + x.XHTTPSeqPlacement;
                if(!x.XHTTPSeqKey.empty())
                    proxy += ", xhttp-seq-key=" + x.XHTTPSeqKey;
                if(!x.XHTTPUplinkDataPlacement.empty())
                    proxy += ", xhttp-uplink-data-placement=" + x.XHTTPUplinkDataPlacement;
                if(!x.XHTTPUplinkDataKey.empty())
                    proxy += ", xhttp-uplink-data-key=" + x.XHTTPUplinkDataKey;
                if(!x.XHTTPUplinkChunkSize.empty())
                    proxy += ", xhttp-uplink-chunk-size=" + x.XHTTPUplinkChunkSize;
                if(!x.XHTTPNoGRPCHeader.is_undef())
                    proxy += ", xhttp-no-grpc-header=" + x.XHTTPNoGRPCHeader.get_str();
                if(!x.XHTTPScMaxEachPostBytes.empty())
                    proxy += ", xhttp-max-each-post-bytes=" + x.XHTTPScMaxEachPostBytes;
                if(!x.XHTTPScMinPostsIntervalMs.empty())
                    proxy += ", xhttp-min-posts-interval=" + x.XHTTPScMinPostsIntervalMs;
                if(!x.XHTTPReuseMaxConcurrency.empty())
                    proxy += ", xhttp-xmux-max-concurrency=" + x.XHTTPReuseMaxConcurrency;
                if(!x.XHTTPReuseMaxConnections.empty())
                    proxy += ", xhttp-xmux-max-connections=" + x.XHTTPReuseMaxConnections;
                if(!x.XHTTPReuseCMaxReuseTimes.empty())
                    proxy += ", xhttp-xmux-max-reuse-times=" + x.XHTTPReuseCMaxReuseTimes;
                if(!x.XHTTPReuseHMaxRequestTimes.empty())
                    proxy += ", xhttp-xmux-max-request-times=" + x.XHTTPReuseHMaxRequestTimes;
                if(!x.XHTTPReuseHMaxReusableSecs.empty())
                    proxy += ", xhttp-xmux-max-reusable-secs=" + x.XHTTPReuseHMaxReusableSecs;
                if(x.XHTTPReuseHKeepAlivePeriod > 0)
                    proxy += ", xhttp-xmux-keep-alive=" + std::to_string(x.XHTTPReuseHKeepAlivePeriod);
                break;
            default: // http/h2/quic/mkcp and friends are not supported by Surge
                continue;
            }
            if(!x.PublicKey.empty())
            {
                proxy += ", reality-public-key=" + x.PublicKey;
                if(!x.ShortID.empty())
                    proxy += ", reality-short-id=" + x.ShortID;
            }
            else if(tlssecure)
                proxy += ", tls=true";
            // Vision requires RAW with TLS/REALITY/Encryption, or WS/XHTTP with Encryption; never gRPC
            if(!x.Flow.empty())
            {
                bool flow_supported;
                switch(hash_(transproto))
                {
                case "grpc"_hash:
                    flow_supported = false;
                    break;
                case "ws"_hash:
                case "xhttp"_hash:
                    flow_supported = !x.Encryption.empty() && x.Encryption != "none";
                    break;
                default:
                    flow_supported = tlssecure || !x.PublicKey.empty() || (!x.Encryption.empty() && x.Encryption != "none");
                    break;
                }
                if(flow_supported)
                    proxy += ", flow=" + x.Flow;
            }
            if(!x.Encryption.empty() && x.Encryption != "none")
                proxy += ", encryption=" + x.Encryption;
            if(tlssecure || !x.PublicKey.empty())
            {
                std::string vless_sni = !x.SNI.empty() ? x.SNI : x.ServerName;
                if(vless_sni.empty() && transproto != "grpc" && !host.empty())
                    vless_sni = host;
                if(!vless_sni.empty())
                    proxy += ", sni=" + vless_sni;
                std::string vless_alpn = !x.AlpnList.empty() ? (x.AlpnList.size() > 1 ? join(x.AlpnList, ",") : x.AlpnList.front()) : x.Alpn;
                if(!vless_alpn.empty())
                    proxy += ", alpn=" + (vless_alpn.find(',') != std::string::npos ? "\"" + vless_alpn + "\"" : vless_alpn);
                // with REALITY the certificate is verified by the handshake, so these do not apply
                if(tlssecure && x.PublicKey.empty())
                {
                    if(!scv.is_undef())
                        proxy += ", skip-cert-verify=" + scv.get_str();
                    if(!x.Fingerprint.empty())
                        proxy += ", server-cert-fingerprint-sha256=" + x.Fingerprint;
                    if(!x.NameCertVerify.empty())
                        proxy += ", server-cert-verify-name=" + x.NameCertVerify;
                }
            }
            if(tlssecure || !x.PublicKey.empty())
                appendSurgeTlsExtras(proxy, x);
            appendShadowTlsOptions(proxy, x, true);
            break;
        default:
            continue;
        }

        if(!tfo.is_undef())
            proxy += ", tfo=" + tfo.get_str();
        // SSH and Trust Tunnel do not support UDP relay per Surge manual
        if(!udp.is_undef() && x.Type != ProxyType::SSH && x.Type != ProxyType::TrustTunnel)
            proxy += ", udp-relay=" + udp.get_str();
        if(surge_ver == -3 && !x.AnyTLSBlockQUIC.is_undef())
            proxy += ", block-quic=" + std::string(x.AnyTLSBlockQUIC.get() ? "true" : "false");

        if (!underlying_proxy.empty())
            proxy += ", underlying-proxy=" + underlying_proxy;

        if (ext.nodelist)
            output_nodelist += x.Remark + " = " + proxy + "\n";
        else
        {
            ini.set("{NONAME}", x.Remark + " = " + proxy);
            nodelist.emplace_back(x);
        }
        remarks_list.emplace_back(x.Remark);
    }

    if(ext.nodelist)
        return output_nodelist;

    string_multimap original_groups;
    ini.set_current_section("Proxy Group");
    ini.get_items(original_groups);
    ini.erase_section();

    // Surge uses "icon-url", while Loon/QuantumultX use "img-url". Both spellings are
    // accepted here so that a base config written for the sibling format keeps its icons.
    std::map<std::string, std::string> original_group_icons;
    for(const auto &item : original_groups)
    {
        std::string icon = group_icon::extract(item.second);
        std::string name = trim(item.first);
        if(!icon.empty() && original_group_icons.find(name) == original_group_icons.end())
            original_group_icons[name] = std::move(icon);
    }
    auto resolveGroupIcon = [&original_group_icons](const ProxyGroupConfig &group) -> std::string
    {
        if(!group.Icon.empty())
            return group.Icon;
        auto iter = original_group_icons.find(group.Name);
        return iter == original_group_icons.end() ? "" : iter->second;
    };
    // Surfboard shares this generator but does not document group icon support.
    const bool group_icon_supported = surge_ver != -3;

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        string_array filtered_nodelist;
        std::string group;

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::Smart:
        case ProxyGroupType::URLTest:
        case ProxyGroupType::Fallback:
            break;
        case ProxyGroupType::LoadBalance:
            if(surge_ver < 1 && surge_ver != -3)
                continue;
            break;
        case ProxyGroupType::SSID:
            group = x.TypeStr() + ",default=" + x.Proxies[0] + ",";
                group += join(x.Proxies.begin() + 1, x.Proxies.end(), ",");
            if(group_icon_supported)
            {
                std::string icon_url = resolveGroupIcon(x);
                if(!icon_url.empty())
                    group += ",icon-url=" + icon_url;
            }
                ini.set("{NONAME}", x.Name + " = " + group); //insert order
            continue;
        default:
            continue;
        }

        for(const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if(filtered_nodelist.empty())
            filtered_nodelist.emplace_back("DIRECT");

        if(filtered_nodelist.size() == 1)
        {
            group = toLower(filtered_nodelist[0]);
            switch(hash_(group))
            {
            case "direct"_hash:
            case "reject"_hash:
            case "reject-tinygif"_hash:
                ini.set("Proxy", "{NONAME}", x.Name + " = " + group);
                continue;
            }
        }

        group = x.TypeStr() + ",";
        group += join(filtered_nodelist, ",");
        if(x.Type == ProxyGroupType::URLTest || x.Type == ProxyGroupType::Fallback || x.Type == ProxyGroupType::LoadBalance)
        {
            group += ",url=" + x.Url + ",interval=" + std::to_string(x.Interval);
            if(x.Tolerance > 0)
                group += ",tolerance=" + std::to_string(x.Tolerance);
            if(x.Timeout > 0)
                group += ",timeout=" + std::to_string(x.Timeout);
            if(!x.Persistent.is_undef())
                group += ",persistent=" + x.Persistent.get_str();
            if(!x.EvaluateBeforeUse.is_undef())
                group += ",evaluate-before-use=" + x.EvaluateBeforeUse.get_str();
        }

        if(group_icon_supported)
        {
            std::string icon_url = resolveGroupIcon(x);
            if(!icon_url.empty())
                group += ",icon-url=" + icon_url;
        }

        ini.set("{NONAME}", x.Name + " = " + group); //insert order
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, surge_ver, ext.overwrite_original_rules, ext.managed_config_prefix, !ext.use_domain_set);

    return ini.to_string();
}

std::string proxyToSurfboard(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    return proxyToSurge(nodes, base_conf, ruleset_content_array, extra_proxy_group, -3, ext);
}

// mirrors mihomo converter.go (cbfc624): a tsubasa:// link only carries
// plain-number port lists — ranges must not be emitted or the node is
// dropped by mihomo and by our own link parser on the next import.
// subconverter's split() drops trailing empty segments (unlike Go's
// strings.Split), so empty segments are rejected explicitly, and the value
// is parsed without std::atoi, whose overflow wrap could admit values
// outside 1..65535 (mihomo uses ParseUint with bitSize 16).
static bool tsubasaLinkPortsValid(const std::string &value)
{
    if(value.empty() || value.front() == ',' || value.back() == ',' ||
       value.find(",,") != std::string::npos)
        return false;
    string_array items = split(value, ",");
    if(items.empty() || items.size() > 8)
        return false;
    std::vector<int> seen;
    for(const std::string &raw : items)
    {
        std::string item = trim(raw);
        if(item.empty() || item.find_first_not_of("0123456789") != std::string::npos)
            return false;
        long port = 0;
        for(char c : item)
        {
            port = port * 10 + (c - '0');
            if(port > 65535)
                return false;
        }
        if(port < 1)
            return false;
        for(int prior : seen)
        {
            if(prior == static_cast<int>(port))
                return false;
        }
        seen.push_back(static_cast<int>(port));
    }
    return true;
}

std::string proxyToSingle(std::vector<Proxy> &nodes, int types, extra_settings &ext)
{
    /// types: SS=1 SSR=2 VMess=4 Trojan=8 hysteria=16 vless=32 sudoku=64 hysteria2=128 tuic=256 anytls=512 trusttunnel=1024 mieru=2048 wireguard=4096 masque=8192 openvpn=16384 shadowquic=32768 naive=65536 tsubasa=131072
    std::string proxyStr, allLinks;
    bool ss = GETBIT(types, 1), ssr = GETBIT(types, 2), vmess = GETBIT(types, 3), trojan = GETBIT(types, 4), hysteria = GETBIT(types, 5), vless = GETBIT(types, 6), sudoku = GETBIT(types, 7), hysteria2 = GETBIT(types, 8), tuic = GETBIT(types, 9), anytls = GETBIT(types, 10), trusttunnel = GETBIT(types, 11), mieru = GETBIT(types, 12), wireguard = GETBIT(types, 13), masque = GETBIT(types, 14), openvpn = GETBIT(types, 15), shadowquic = GETBIT(types, 16), naive = GETBIT(types, 17), tsubasa = GETBIT(types, 18);

    for(Proxy &x : nodes)
    {
        std::string remark = x.Remark;
        std::string &hostname = x.Hostname, &password = x.Password, &username = x.Username, &method = x.EncryptMethod, &plugin = x.Plugin, &pluginopts = x.PluginOption, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &fake_type = x.FakeType, &flow = x.Flow, &public_key = x.PublicKey, &short_id = x.ShortID, &spider_x = x.SpiderX, &fingerprint = x.Fingerprint, &packet_encoding = x.PacketEncoding, &mode = x.GRPCMode, &tls = x.TLSStr, &faketype = x.FakeType, &ports = x.Ports;
        std::string id = (x.Type == ProxyType::VLESS) ? x.UUID : x.UserId;
        std::string sni = (x.Type == ProxyType::VLESS || x.Type == ProxyType::Hysteria || x.Type == ProxyType::Hysteria2 || x.Type == ProxyType::TUIC || x.Type == ProxyType::AnyTLS || x.Type == ProxyType::ShadowQuic) ? x.SNI : x.ServerName;
        bool &tlssecure = x.TLSSecure;
        std::vector<string> alpns = x.AlpnList;
        std::string port = std::to_string(x.Port);
        std::string aid = std::to_string(x.AlterId);

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            if(ss)
            {
                std::string query;
                auto append_query = [&query](const std::string &key, const std::string &value) {
                    if(value.empty())
                        return;
                    if(!query.empty())
                        query += "&";
                    query += key + "=" + value;
                };
                proxyStr = "ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname + ":" + port;
                if(!plugin.empty())
                {
                    std::string plugin_value = plugin;
                    if(!pluginopts.empty())
                        plugin_value += ";" + pluginopts;
                    append_query("plugin", urlEncode(plugin_value));
                }
                if(!x.UDP.is_undef())
                    append_query("udp", x.UDP.get() ? "1" : "0");
                if(!x.TCPFastOpen.is_undef())
                    append_query("tfo", x.TCPFastOpen.get() ? "1" : "0");
                if(!x.AllowInsecure.is_undef())
                    append_query("insecure", x.AllowInsecure.get() ? "1" : "0");
                if(!x.IPVersion.empty())
                    append_query("ip-version", urlEncode(x.IPVersion));
                if(!x.ClientFingerprint.empty())
                    append_query("client-fingerprint", urlEncode(x.ClientFingerprint));
                if(!x.UDPoverTCP.is_undef())
                    append_query("udp-over-tcp", x.UDPoverTCP.get() ? "1" : "0");
                if(x.UDPOverTCPVersion > 0)
                    append_query("udp-over-tcp-version", std::to_string(x.UDPOverTCPVersion));
                if(!query.empty())
                    proxyStr += "/?" + query;
                proxyStr += "#" + urlEncode(remark);
            }
            else if(ssr)
            {
                if(std::find(ssr_ciphers.begin(), ssr_ciphers.end(), method) != ssr_ciphers.end() && plugin.empty())
                    proxyStr = "ssr://" + urlSafeBase64Encode(hostname + ":" + port + ":origin:" + method + ":plain:" + urlSafeBase64Encode(password) \
                               + "/?group=" + urlSafeBase64Encode(x.Group) + "&remarks=" + urlSafeBase64Encode(remark));
            }
            else
                continue;
            break;
        case ProxyType::ShadowsocksR:
            if(ssr)
            {
                proxyStr = "ssr://" + urlSafeBase64Encode(hostname + ":" + port + ":" + protocol + ":" + method + ":" + obfs + ":" + urlSafeBase64Encode(password) \
                           + "/?group=" + urlSafeBase64Encode(x.Group) + "&remarks=" + urlSafeBase64Encode(remark) \
                           + "&obfsparam=" + urlSafeBase64Encode(obfsparam) + "&protoparam=" + urlSafeBase64Encode(protoparam));
            }
            else if(ss)
            {
                if(std::find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() && protocol == "origin" && obfs == "plain")
                    proxyStr = "ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname + ":" + port + "#" + urlEncode(remark);
            }
            else
                continue;
            break;
        case ProxyType::VMess:
            if(!vmess)
                continue;
            {
                std::string vmess_sni = sni.empty() ? (tlssecure ? host : "") : sni;
                std::string vmess_alpn;
                if(!alpns.empty())
                    vmess_alpn = alpns[0];
                std::string vmess_skip_cert_verify;
                if(!x.AllowInsecure.is_undef())
                    vmess_skip_cert_verify = x.AllowInsecure.get() ? "true" : "false";
                std::string vmess_udp, vmess_tfo, vmess_ip_version, vmess_packet_encoding, vmess_authlen, vmess_globalpad, vmess_ech_enable, vmess_ech_config, vmess_client_fp;
                if(!x.UDP.is_undef())
                    vmess_udp = x.UDP.get() ? "true" : "false";
                if(!x.TCPFastOpen.is_undef())
                    vmess_tfo = x.TCPFastOpen.get() ? "true" : "false";
                if(!x.IPVersion.empty())
                    vmess_ip_version = x.IPVersion;
                if(!x.PacketEncoding.empty())
                    vmess_packet_encoding = x.PacketEncoding;
                if(!x.AuthenticatedLength.is_undef())
                    vmess_authlen = x.AuthenticatedLength.get() ? "true" : "false";
                if(!x.GlobalPadding.is_undef())
                    vmess_globalpad = x.GlobalPadding.get() ? "true" : "false";
                if(!x.EchEnable.is_undef())
                    vmess_ech_enable = x.EchEnable.get() ? "true" : "false";
                if(!x.EchConfig.empty())
                    vmess_ech_config = x.EchConfig;
                if(!x.ClientFingerprint.empty())
                    vmess_client_fp = x.ClientFingerprint;
                else if(!fingerprint.empty())
                    vmess_client_fp = fingerprint;
                proxyStr = "vmess://" + base64Encode(vmessLinkConstruct(remark, hostname, port, faketype, id, aid, transproto, path, host, tlssecure ? "tls" : "", vmess_sni, vmess_alpn, fingerprint, vmess_skip_cert_verify, vmess_udp, vmess_tfo, vmess_ip_version, vmess_packet_encoding, vmess_authlen, vmess_globalpad, vmess_ech_enable, vmess_ech_config, vmess_client_fp));
            }
            break;
        case ProxyType::Trojan:
            if(!trojan)
                continue;
            proxyStr = "trojan://" + password + "@" + hostname + ":" + port + "?allowInsecure=" + (x.AllowInsecure.get() ? "1" : "0");
            if(!sni.empty())
                proxyStr += "&sni=" + sni;
            else if(!host.empty())
                proxyStr += "&sni=" + host;
            if(!x.UDP.is_undef())
                proxyStr += "&udp=" + std::string(x.UDP.get() ? "1" : "0");
            if(!x.TCPFastOpen.is_undef())
                proxyStr += "&tfo=" + std::string(x.TCPFastOpen.get() ? "1" : "0");
            if(!flow.empty())
                proxyStr += "&flow=" + urlEncode(flow);
            if(!fingerprint.empty())
                proxyStr += "&fingerprint=" + fingerprint;
            if(!x.ClientFingerprint.empty())
                proxyStr += "&client-fingerprint=" + x.ClientFingerprint;
            if(!alpns.empty())
                proxyStr += "&alpn=" + urlEncode(alpns[0]);
            if(transproto == "grpc")
            {
                proxyStr += "&type=grpc";
                if(!path.empty())
                    proxyStr += "&serviceName=" + urlEncode(path);
            }
            if(transproto == "ws")
            {
                proxyStr += "&ws=1";
                if(!path.empty())
                    proxyStr += "&wspath=" + urlEncode(path);
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::Sudoku:
            if(!sudoku)
                continue;
            proxyStr = "sudoku://" + hostname + ":" + port;
            if(!x.Key.empty())
                proxyStr += "?" + std::string("key=") + urlEncode(x.Key);
            if(!x.ServerKey.empty())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("server-key=") + urlEncode(x.ServerKey);
            if(!x.AEAD.empty())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("aead-method=") + urlEncode(x.AEAD);
            if(x.PaddingMin > 0)
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("padding-min=") + std::to_string(x.PaddingMin);
            if(x.PaddingMax > 0)
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("padding-max=") + std::to_string(x.PaddingMax);
            if(x.PaddingRate >= 0)
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("padding-rate=") + paddingRateToString(x.PaddingRate);
            if(!x.TableType.empty())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("table-type=") + urlEncode(x.TableType);
            if(!x.UDPMode.empty())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("udp-mode=") + urlEncode(x.UDPMode);
            if(x.Conns > 0)
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("conns=") + std::to_string(x.Conns);
            if(!x.HTTPMask.is_undef())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("http-mask=") + (x.HTTPMask.get() ? "1" : "0");
            if(!x.HTTPMaskMode.empty())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("http-mask-mode=") + urlEncode(x.HTTPMaskMode);
            if(!x.HTTPMaskTLS.is_undef())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("http-mask-tls=") + (x.HTTPMaskTLS.get() ? "1" : "0");
            if(!x.HTTPMaskHost.empty())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("http-mask-host=") + urlEncode(x.HTTPMaskHost);
            if(!x.HTTPMaskMultiplex.empty())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("http-mask-multiplex=") + urlEncode(x.HTTPMaskMultiplex);
            if(!x.DisableHTTPMask.is_undef())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("disable-http-mask=") + (x.DisableHTTPMask.get() ? "1" : "0");
            if(!x.PathRoot.empty())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("path-root=") + urlEncode(x.PathRoot);
            if(x.HandshakeTimeout > 0)
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("handshake-timeout=") + std::to_string(x.HandshakeTimeout);
            if(!x.EnablePureDownlink.is_undef())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("enable-pure-downlink=") + (x.EnablePureDownlink.get() ? "1" : "0");
            if(!x.CustomTable.empty())
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("custom-table=") + urlEncode(x.CustomTable);
            if(!x.CustomTables.empty())
            {
                std::string joined_tables;
                for(size_t i = 0; i < x.CustomTables.size(); ++i)
                {
                    if(i != 0) joined_tables += ",";
                    joined_tables += x.CustomTables[i];
                }
                proxyStr += (proxyStr.find('?') == std::string::npos ? "?" : "&") + std::string("custom-tables=") + urlEncode(joined_tables);
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::TrustTunnel:
            if(!trusttunnel)
                continue;
            proxyStr = "trusttunnel://" + urlSafeBase64Encode(username + ":" + password) + "@" + hostname + ":" + port;
            {
                std::string query;
                auto append_query = [&query](const std::string &key, const std::string &value) {
                    if(value.empty())
                        return;
                    if(!query.empty())
                        query += "&";
                    query += key + "=" + urlEncode(value);
                };
                if(!sni.empty())
                    append_query("sni", sni);
                else if(!host.empty())
                    append_query("sni", host);
                if(!alpns.empty())
                    append_query("alpn", join(alpns, ","));
                if(!x.ClientFingerprint.empty())
                    append_query("client-fingerprint", x.ClientFingerprint);
                if(!x.HealthCheck.is_undef())
                    append_query("health-check", x.HealthCheck.get() ? "true" : "false");
                if(!x.UDP.is_undef())
                    append_query("udp", x.UDP.get() ? "1" : "0");
                if(!x.AllowInsecure.is_undef())
                    append_query("skip-cert-verify", x.AllowInsecure.get() ? "1" : "0");
                if(!x.QUIC.is_undef())
                    append_query("quic", x.QUIC.get() ? "true" : "false");
                if(!x.H3.is_undef())
                    append_query("h3", x.H3.get() ? "true" : "false");
                if(!x.CustomHeaders.empty())
                    append_query("headers", x.CustomHeaders);
                if(!x.CongestionController.empty())
                    append_query("congestion-controller", x.CongestionController);
                if(x.CWND > 0)
                    append_query("cwnd", std::to_string(x.CWND));
                if(!x.BBRProfile.empty())
                    append_query("bbr-profile", x.BBRProfile);
                if(!x.Fingerprint.empty())
                    append_query("fingerprint", x.Fingerprint);
                if(!x.Certificate.empty())
                    append_query("certificate", x.Certificate);
                if(!x.CertificateKey.empty())
                    append_query("private-key", x.CertificateKey);
                if(!x.NameCertVerify.empty())
                    append_query("name-cert-verify", x.NameCertVerify);
                if(x.GrpcMaxConnections > 0)
                    append_query("max-connections", std::to_string(x.GrpcMaxConnections));
                if(x.GrpcMinStreams > 0)
                    append_query("min-streams", std::to_string(x.GrpcMinStreams));
                if(x.GrpcMaxStreams > 0)
                    append_query("max-streams", std::to_string(x.GrpcMaxStreams));
                if(!query.empty())
                    proxyStr += "?" + query;
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::Tailscale:
        case ProxyType::ZeroTier:
        case ProxyType::SSH:
            continue;
        case ProxyType::OpenVPN:
            if(!openvpn)
                continue;
            // OpenVPN URL format: openvpn://[username:password@]server:port?proto=udp&cipher=AES-256-GCM&auth=SHA256&ca=<base64>&cert=<base64>&key=<base64>&tls-crypt=<base64>
            if(!username.empty() && !password.empty())
                proxyStr = "openvpn://" + urlEncode(username) + ":" + urlEncode(password) + "@" + hostname + ":" + port;
            else
                proxyStr = "openvpn://" + hostname + ":" + port;
            {
                std::string query;
                auto append_query = [&query](const std::string &key, const std::string &value) {
                    if(value.empty())
                        return;
                    if(!query.empty())
                        query += "&";
                    query += key + "=" + urlEncode(value);
                };
                if(!transproto.empty() && transproto != "udp")
                    append_query("proto", transproto);
                if(!x.OpenVPNDev.empty())
                    append_query("dev", x.OpenVPNDev);
                if(!method.empty())
                    append_query("cipher", method);
                if(!x.Auth.empty())
                    append_query("auth", x.Auth);
                if(!x.Ca.empty())
                    append_query("ca", urlSafeBase64Encode(x.Ca));
                if(!x.Certificate.empty())
                    append_query("cert", urlSafeBase64Encode(x.Certificate));
                if(!x.CertificateKey.empty())
                    append_query("key", urlSafeBase64Encode(x.CertificateKey));
                if(!x.OpenVPNTLSCrypt.empty())
                    append_query("tls-crypt", urlSafeBase64Encode(x.OpenVPNTLSCrypt));
                if(!x.OpenVPNTLSAuth.empty())
                    append_query("tls-auth", urlSafeBase64Encode(x.OpenVPNTLSAuth));
                if(!x.OpenVPNKeyDirection.empty())
                    append_query("key-direction", x.OpenVPNKeyDirection);
                if(x.OpenVPNHandshakeTimeout > 0)
                    append_query("handshake-timeout", std::to_string(x.OpenVPNHandshakeTimeout));
                if(x.OpenVPNTranWindow >= 0)
                    append_query("tran-window", std::to_string(x.OpenVPNTranWindow));
                if(!x.CompLZO.empty())
                    append_query("comp-lzo", x.CompLZO);
                if(x.OpenVPNPing > 0)
                    append_query("ping", std::to_string(x.OpenVPNPing));
                if(x.OpenVPNPingRestart > 0)
                    append_query("ping-restart", std::to_string(x.OpenVPNPingRestart));
                if(x.Mtu > 0)
                    append_query("mtu", std::to_string(x.Mtu));
                if(!x.RemoteDnsResolve.is_undef())
                    append_query("remote-dns-resolve", x.RemoteDnsResolve.get() ? "1" : "0");
                if(!x.DnsServers.empty())
                    append_query("dns", join(x.DnsServers, ","));
                if(!x.UDP.is_undef())
                    append_query("udp", x.UDP.get() ? "1" : "0");
                if(!x.OpenVPNPeerInfo.empty())
                {
                    std::string peer_info_str;
                    for(const auto &[k, v] : x.OpenVPNPeerInfo)
                    {
                        if(!peer_info_str.empty())
                            peer_info_str += ";";
                        peer_info_str += k + "=" + v;
                    }
                    append_query("peer-info", peer_info_str);
                }
                if(!query.empty())
                    proxyStr += "?" + query;
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::WireGuard:
            if(!wireguard)
                continue;
            proxyStr = "wireguard://" + public_key + "@" + hostname + ":" + port;
            {
                std::string query;
                auto append_query = [&query](const std::string &key, const std::string &value) {
                    if(value.empty())
                        return;
                    if(!query.empty())
                        query += "&";
                    query += key + "=" + urlEncode(value);
                };
                append_query("private-key", x.PrivateKey);
                append_query("self-ip", x.SelfIP);
                append_query("self-ip-v6", x.SelfIPv6);
                append_query("preshared-key", x.PreSharedKey);
                if(!x.DnsServers.empty())
                    append_query("dns", join(x.DnsServers, ","));
                if(x.Mtu > 0)
                    append_query("mtu", std::to_string(x.Mtu));
                if(!x.AllowedIPs.empty())
                    append_query("allowed-ips", x.AllowedIPs);
                if(x.KeepAlive > 0)
                    append_query("keepalive", std::to_string(x.KeepAlive));
                if(!x.Reserved.empty())
                    append_query("reserved", join(x.Reserved, ","));
                if(!x.Peers.empty())
                    append_query("peers", join(x.Peers, ","));
                append_query("dialer-proxy", x.DialerProxy);
                if(!x.RemoteDnsResolve.is_undef())
                    append_query("remote-dns-resolve", x.RemoteDnsResolve.get() ? "1" : "0");
                if(!query.empty())
                    proxyStr += "/?" + query;
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::Masque:
            if(!masque)
                continue;
            proxyStr = "masque://" + hostname + ":" + port + "?";
            if(!x.PrivateKey.empty())
                proxyStr += "private_key=" + urlEncode(x.PrivateKey) + "&";
            if(!x.PublicKey.empty())
                proxyStr += "public_key=" + urlEncode(x.PublicKey) + "&";
            if(!x.IP.empty())
                proxyStr += "ip=" + urlEncode(x.IP) + "&";
            if(!x.MasqueIPv6.empty())
                proxyStr += "ipv6=" + urlEncode(x.MasqueIPv6) + "&";
            if(x.Mtu > 0)
                proxyStr += "mtu=" + std::to_string(x.Mtu) + "&";
            if(!x.TransferProtocol.empty())
                proxyStr += "network=" + urlEncode(x.TransferProtocol) + "&";
            if(!x.UDP.is_undef())
                proxyStr += string("udp=") + (x.UDP.get() ? "1" : "0") + "&";
            if(!x.UnderlyingProxy.empty())
                proxyStr += "dialer_proxy=" + urlEncode(x.UnderlyingProxy) + "&";
            if(!x.RemoteDnsResolve.is_undef())
                proxyStr += string("remote_dns_resolve=") + (x.RemoteDnsResolve.get() ? "1" : "0") + "&";
            if(!x.DnsServers.empty())
                proxyStr += "dns=" + urlEncode(join(x.DnsServers, ",")) + "&";
            if(!x.CongestionController.empty())
                proxyStr += "congestion_controller=" + urlEncode(x.CongestionController) + "&";
            if(!x.BBRProfile.empty())
                proxyStr += "bbr-profile=" + urlEncode(x.BBRProfile) + "&";
            if(!x.SNI.empty())
                proxyStr += "sni=" + urlEncode(x.SNI) + "&";
            if(x.CWND > 0)
                proxyStr += "cwnd=" + std::to_string(x.CWND) + "&";
            if(x.HandshakeTimeout > 0)
                proxyStr += "handshake-timeout=" + std::to_string(x.HandshakeTimeout) + "&";
            if(!x.AllowInsecure.is_undef() && x.AllowInsecure.get())
                proxyStr += "insecure=1&";
            if(!x.MasqueURI.empty())
                proxyStr += "uri=" + urlEncode(x.MasqueURI) + "&";
            if(proxyStr.back() == '&')
                proxyStr.pop_back();
            else if(proxyStr.back() == '?')
                proxyStr.pop_back();
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::Hysteria:
            if(!hysteria)
                continue;
            proxyStr = "hysteria://" + hostname + ":" + port + "?";
            if(!protocol.empty())
                proxyStr += "protocol=" + protocol + "&";
            if(!obfsparam.empty())
                proxyStr += "obfs-protocol=" + obfsparam + "&";
            if(!x.Up.empty())
            {
                if(x.UpSpeed > 0)
                    proxyStr += "upmbps=" + std::to_string(x.UpSpeed) + "&";
                else if(!x.Up.empty())
                    proxyStr += "up-speed=" + x.Up + "&";
            }
            if(!x.Down.empty())
            {
                if(x.DownSpeed > 0)
                    proxyStr += "downmbps=" + std::to_string(x.DownSpeed) + "&";
                else if(!x.Down.empty())
                    proxyStr += "down-speed=" + x.Down + "&";
            }
            if(!x.Auth.empty())
                proxyStr += "auth=" + urlEncode(x.Auth) + "&";
            if(!x.AuthStr.empty())
                proxyStr += "auth_str=" + urlEncode(x.AuthStr) + "&";
            if(!obfs.empty())
                proxyStr += "obfs=" + obfs + "&";
            if(!sni.empty())
                proxyStr += "peer=" + sni + "&";
            if(!fingerprint.empty())
                proxyStr += "fingerprint=" + fingerprint + "&";
            if(!x.AlpnList.empty())
            {
                proxyStr += "alpn=" + x.AlpnList[0] + "&";
            }
            else if(!x.Alpn.empty())
                proxyStr += "alpn=" + x.Alpn + "&";
            if(!x.Ca.empty())
                proxyStr += "ca=" + x.Ca + "&";
            if(!x.CaStr.empty())
                proxyStr += "ca-str=" + x.CaStr + "&";
            if(x.RecvWindowConn > 0)
                proxyStr += "recv-window-conn=" + std::to_string(x.RecvWindowConn) + "&";
            if(x.RecvWindow > 0)
                proxyStr += "recv-window=" + std::to_string(x.RecvWindow) + "&";
            if(!x.DisableMtuDiscovery.is_undef() && x.DisableMtuDiscovery.get())
                proxyStr += "disable-mtu-discovery=true&";
            if(x.HopInterval > 0)
                proxyStr += "hop-interval=" + std::to_string(x.HopInterval) + "&";
            if(!x.AllowInsecure.is_undef() && x.AllowInsecure.get())
                proxyStr += "insecure=true&";
            if(proxyStr.back() == '&')
                proxyStr.pop_back();
            else if(proxyStr.back() == '?')
                proxyStr.pop_back();
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::Hysteria2:
            if(!hysteria2)
                continue;
            {
                const std::string auth = password.empty() ? x.Auth : password;
                auto append_query = [&proxyStr](const std::string &key, const std::string &value) {
                    if(value.empty())
                        return;
                    proxyStr += (proxyStr.find("/?") == std::string::npos ? "/?" : "&");
                    proxyStr += key + "=" + urlEncode(value);
                };
                proxyStr = "hysteria2://";
                if(!auth.empty())
                    proxyStr += urlEncode(auth) + "@";
                proxyStr += isIPv6(hostname) ? ("[" + hostname + "]") : hostname;
                if(!ports.empty())
                    proxyStr += ":" + ports;
                else if(!port.empty())
                    proxyStr += ":" + port;
                if(!x.AllowInsecure.is_undef())
                    append_query("insecure", x.AllowInsecure.get() ? "1" : "0");
                if(!obfs.empty() && obfs != "none")
                {
                    append_query("obfs", obfs);
                    append_query("obfs-password", obfsparam);
                }
                append_query("sni", sni);
                append_query("pinSHA256", fingerprint);
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::TUIC:
            if(!tuic)
                continue;
            if(!x.Token.empty())
            {
                proxyStr = "tuic://" + x.Token + "@" + hostname + ":" + port + "?";
            }
            else if(!x.UUID.empty() && !password.empty())
            {
                proxyStr = "tuic://" + x.UUID + ":" + password + "@" + hostname + ":" + port + "?";
            }
            else
            {
                continue;
            }
            if(x.TuicVersion > 0)
                proxyStr += "version=" + std::to_string(x.TuicVersion) + "&";
            else if(!x.Token.empty())
                proxyStr += "version=4&";
            if(!x.HeartbeatInterval.empty())
                proxyStr += "heartbeat_interval=" + x.HeartbeatInterval + "&";
            if(!x.DisableSNI.is_undef() && x.DisableSNI.get())
                proxyStr += "disable_sni=true&";
            if(!x.ReduceRTT.is_undef() && x.ReduceRTT.get())
                proxyStr += "reduce_rtt=true&";
            if(x.RequestTimeout > 0)
                proxyStr += "request_timeout=" + std::to_string(x.RequestTimeout) + "&";
            if(!x.UdpRelayMode.empty())
                proxyStr += "udp_relay_mode=" + x.UdpRelayMode + "&";
            if(!x.CongestionController.empty())
                proxyStr += "congestion_control=" + x.CongestionController + "&";
            if(x.CWND > 0)
                proxyStr += "cwnd=" + std::to_string(x.CWND) + "&";
            if(x.RecvWindowConn > 0)
                proxyStr += "recv_window_conn=" + std::to_string(x.RecvWindowConn) + "&";
            if(x.RecvWindow > 0)
                proxyStr += "recv_window=" + std::to_string(x.RecvWindow) + "&";
            if(!x.DisableMtuDiscovery.is_undef() && x.DisableMtuDiscovery.get())
                proxyStr += "disable_mtu_discovery=true&";
            if(x.MaxDatagramFrameSize > 0)
                proxyStr += "max_datagram_frame_size=" + std::to_string(x.MaxDatagramFrameSize) + "&";
            if(!x.UDPOverStream.is_undef() && x.UDPOverStream.get())
                proxyStr += "udp_over_stream=true&";
            if(x.UDPOverStreamVersion > 0)
                proxyStr += "udp_over_stream_version=" + std::to_string(x.UDPOverStreamVersion) + "&";
            if(x.MaxUdpRelayPacketSize > 0)
                proxyStr += "max_udp_relay_packet_size=" + std::to_string(x.MaxUdpRelayPacketSize) + "&";
            if(x.MaxOpenStreams > 0)
                proxyStr += "max_open_streams=" + std::to_string(x.MaxOpenStreams) + "&";
            if(!x.Alpn.empty())
                proxyStr += "alpn=" + x.Alpn + "&";
            if(!sni.empty())
                proxyStr += "sni=" + sni + "&";
            if(!x.FastOpen.is_undef() && x.FastOpen.get())
                proxyStr += "fast_open=true&";
            if(!x.AllowInsecure.is_undef() && x.AllowInsecure.get())
            {
                proxyStr += "insecure=true&";
                proxyStr += "allowInsecure=1&";
            }
            if(proxyStr.back() == '&')
                proxyStr.pop_back();
            else if(proxyStr.back() == '?')
                proxyStr.pop_back();
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::AnyTLS:
            if(!anytls)
                continue;
            if(password.empty())
                continue;
            proxyStr = "anytls://" + urlEncode(password) + "@" + hostname;
            if(x.Port != 443)
                proxyStr += ":" + port;
            {
                std::string query;
                if(!sni.empty())
                    query += "sni=" + urlEncode(sni);
                if(!x.AllowInsecure.is_undef())
                {
                    if(!query.empty())
                        query += "&";
                    query += std::string("insecure=") + (x.AllowInsecure.get() ? "1" : "0");
                }
                if(!x.Reuse.is_undef())
                {
                    if(!query.empty())
                        query += "&";
                    query += std::string("reuse=") + (x.Reuse.get() ? "1" : "0");
                }
                if(!query.empty())
                    proxyStr += "/?" + query;
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::ShadowQuic:
            if(!shadowquic)
                continue;
            proxyStr = "shadowquic://" + urlEncode(username) + ":" + urlEncode(password) + "@" + hostname + ":" + port;
            {
                std::string query;
                auto append_query = [&query](const std::string &key, const std::string &value) {
                    if(value.empty())
                        return;
                    if(!query.empty())
                        query += "&";
                    query += key + "=" + urlEncode(value);
                };
                if(!sni.empty())
                    append_query("sni", sni);
                if(!x.AlpnList.empty())
                    append_query("alpn", join(x.AlpnList, ","));
                if(!x.QUICVersions.empty())
                    append_query("quic-versions", join(x.QUICVersions, ","));
                if(!x.UDPOverStream.is_undef())
                    append_query("udp-over-stream", x.UDPOverStream.get() ? "1" : "0");
                if(!x.ZeroRTT.is_undef())
                    append_query("zero-rtt", x.ZeroRTT.get() ? "1" : "0");
                if(x.KeepAliveInterval > 0)
                    append_query("keep-alive-interval", std::to_string(x.KeepAliveInterval));
                if(!x.CongestionController.empty())
                    append_query("congestion-controller", x.CongestionController);
                if(x.CWND > 0)
                    append_query("cwnd", std::to_string(x.CWND));
                if(!x.BBRProfile.empty())
                    append_query("bbr-profile", x.BBRProfile);
                if(x.RecvWindowConn > 0)
                    append_query("recv-window-conn", std::to_string(x.RecvWindowConn));
                if(x.RecvWindow > 0)
                    append_query("recv-window", std::to_string(x.RecvWindow));
                if(!x.DisableMtuDiscovery.is_undef())
                    append_query("disable-mtu-discovery", x.DisableMtuDiscovery.get() ? "1" : "0");
                if(x.MaxDatagramFrameSize > 0)
                    append_query("max-datagram-frame-size", std::to_string(x.MaxDatagramFrameSize));
                if(x.MaxOpenStreams > 0)
                    append_query("max-open-streams", std::to_string(x.MaxOpenStreams));
                if(!x.AllowInsecure.is_undef())
                    append_query("insecure", x.AllowInsecure.get() ? "1" : "0");
                if(!query.empty())
                    proxyStr += "/?" + query;
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::Mieru:
            if(!mieru)
                continue;
            // format: mierus://username:password@host?[port=<num>|port-range=<range>]&protocol=<TCP|UDP>&multiplexing=<...>&handshake-mode=<...>&mtu=<...>&udp=<0|1>
            // strategy: current Proxy model keeps a single endpoint binding, so export keeps one port/protocol pair.
            proxyStr = "mierus://" + urlEncode(username) + ":" + urlEncode(password) + "@" + hostname;
            {
                std::string query;
                auto append_query = [&query](const std::string &key, const std::string &value) {
                    if(value.empty())
                        return;
                    if(!query.empty())
                        query += "&";
                    query += key + "=" + urlEncode(value);
                };
                if(!x.PortRange.empty())
                    append_query("port-range", x.PortRange);
                else if(x.Port != 0)
                    append_query("port", port);
                if(!x.TransferProtocol.empty() && x.TransferProtocol != "TCP")
                    append_query("protocol", x.TransferProtocol);
                if(!x.Multiplexing.empty() && x.Multiplexing != "MULTIPLEXING_LOW")
                    append_query("multiplexing", x.Multiplexing);
                if(!x.HandshakeMode.empty())
                    append_query("handshake-mode", x.HandshakeMode);
                if(x.Mtu > 0)
                    append_query("mtu", std::to_string(x.Mtu));
                if(!x.UDP.is_undef())
                    append_query("udp", x.UDP.get() ? "1" : "0");
                if(!x.TrafficPattern.empty())
                    append_query("traffic-pattern", x.TrafficPattern);
                if(!query.empty())
                    proxyStr += "/?" + query;
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::Naive:
            if(!naive)
                continue;
            // format: naive+(https|http|quic)://[username:]password@host:port?sni=<sni>&insecure-concurrency=<num>#remarks
            proxyStr = (x.NaiveProtocol == "quic" ? "naive+quic://" : x.NaiveProtocol == "http" ? "naive+http://" : "naive+https://") + (username.empty() ? urlEncode(password) : urlEncode(username) + ":" + urlEncode(password)) + "@" + (isIPv6(hostname) ? "[" + hostname + "]" : hostname) + ":" + port;
            {
                std::string query;
                auto append_query = [&query](const std::string &key, const std::string &value) {
                    if(value.empty())
                        return;
                    if(!query.empty())
                        query += "&";
                    query += key + "=" + value;
                };
                if(!x.SNI.empty())
                    append_query("sni", urlEncode(x.SNI));
                if(x.NaiveInsecureConcurrency > 0)
                    append_query("insecure-concurrency", std::to_string(x.NaiveInsecureConcurrency));
                if(!query.empty())
                    proxyStr += "?" + query;
            }
            if(!remark.empty())
                proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::Tsubasa:
            if(!tsubasa)
                continue;
            // format: tsubasa://<password>@host:port[?transport=&obfs=&look=&sni=&hello=&also=#name]
            proxyStr = "tsubasa://" + urlEncode(password) + "@" + (isIPv6(hostname) ? "[" + hostname + "]" : hostname) + ":" + port;
            {
                std::string query;
                auto append_query = [&query](const std::string &key, const std::string &value) {
                    if(value.empty())
                        return;
                    if(!query.empty())
                        query += "&";
                    query += key + "=" + value;
                };
                // mihomo rejects obfs and look together; emitting both would
                // produce a link our own parser drops on the next import
                if(!x.TsubasaLook.empty())
                {
                    append_query("look", urlEncode(x.TsubasaLook));
                    if(!x.TsubasaLookName.empty())
                        append_query("sni", urlEncode(x.TsubasaLookName));
                    if(!x.TsubasaHello.empty())
                        append_query("hello", urlEncode(x.TsubasaHello));
                }
                else if(!x.TsubasaObfs.is_undef() && x.TsubasaObfs.get())
                    append_query("obfs", "tls");
                if(!x.TsubasaTransport.empty() && x.TsubasaTransport != "udp")
                    append_query("transport", urlEncode(x.TsubasaTransport));
                if(!x.TsubasaAlso.empty())
                    append_query("also", urlEncode(join(x.TsubasaAlso, ",")));
                if(!x.TsubasaPorts.empty() && tsubasaLinkPortsValid(x.TsubasaPorts))
                    append_query("ports", urlEncode(x.TsubasaPorts));
                if(!query.empty())
                    proxyStr += "?" + query;
            }
            if(!remark.empty())
                proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::VLESS:
            if(!vless)
                continue;
            proxyStr = "vless://" + (id.empty() ? "00000000-0000-0000-0000-000000000000" : id) + "@" + hostname + ":" + port + "?encryption=none";
            if(!tls.empty() && tls != "none")
                proxyStr += "&security=" + urlEncode(tls);
            if(!flow.empty())
                proxyStr += "&flow=" + urlEncode(flow);
            if(!fingerprint.empty() && fingerprint != "none")
                proxyStr += "&fp=" + urlEncode(fingerprint);
            if(!x.ClientFingerprint.empty())
                proxyStr += "&client-fingerprint=" + urlEncode(x.ClientFingerprint);
            if(!packet_encoding.empty())
            {
                proxyStr += "&packet-encoding=" + urlEncode(packet_encoding);
                proxyStr += "&packetEncoding=" + urlEncode(packet_encoding);
            }
            if(!x.EchConfig.empty())
            {
                proxyStr += "&ech-config=" + urlEncode(x.EchConfig);
                proxyStr += "&ech=" + urlEncode(x.EchConfig);
            }
            if(!x.AllowInsecure.is_undef())
            {
                proxyStr += "&insecure=" + std::string(x.AllowInsecure.get() ? "1" : "0");
                proxyStr += "&allowInsecure=" + std::string(x.AllowInsecure.get() ? "1" : "0");
            }
            if(!x.UDP.is_undef())
                proxyStr += "&udp=" + std::string(x.UDP.get() ? "1" : "0");
            if(!x.TCPFastOpen.is_undef())
                proxyStr += "&tfo=" + std::string(x.TCPFastOpen.get() ? "1" : "0");
            if(!x.XUDP.is_undef())
                proxyStr += "&xudp=" + std::string(x.XUDP.get() ? "1" : "0");
            if(!alpns.empty())
            {
                for(size_t i = 0; i < alpns.size(); i++)
                {
                    if(i == 0)
                        proxyStr += "&alpn=" + urlEncode(alpns[i]);
                    else
                        proxyStr += "%2C" + urlEncode(alpns[i]);
                }
            }
            if(!sni.empty())
                proxyStr += "&sni=" + urlEncode(sni);
            if(!transproto.empty())
            {
                proxyStr += "&type=" + urlEncode(transproto);
                switch(hash_(transproto))
                {
                    case "tcp"_hash:
                        if(!public_key.empty())
                            proxyStr += "&pbk=" + urlEncode(public_key);
                        if(!short_id.empty())
                            proxyStr += "&sid=" + urlEncode(short_id);
                        if(!spider_x.empty())
                            proxyStr += "&spx=" + urlEncode(spider_x);
                        break;
                    case "ws"_hash:
                    case "h2"_hash:
                        if(!fake_type.empty())
                            proxyStr += "&headerType=" + urlEncode(fake_type);
                        if(!host.empty())
                            proxyStr += "&host=" + urlEncode(host);
                        proxyStr += "&path=" + urlEncode(path.empty() ? "/" : path);
                        if(transproto == "ws")
                        {
                            if(x.WsMaxEarlyData > 0)
                                proxyStr += "&ed=" + std::to_string(x.WsMaxEarlyData);
                            if(!x.WsEarlyDataHeaderName.empty())
                                proxyStr += "&eh=" + urlEncode(x.WsEarlyDataHeaderName);
                            if(!x.V2rayHttpUpgrade.is_undef())
                                proxyStr += "&v2ray-http-upgrade=" + std::string(x.V2rayHttpUpgrade.get() ? "true" : "false");
                            if(!x.V2rayHttpUpgradeFastOpen.is_undef())
                                proxyStr += "&v2ray-http-upgrade-fast-open=" + std::string(x.V2rayHttpUpgradeFastOpen.get() ? "true" : "false");
                        }
                        break;
                    case "xhttp"_hash:
                        if(!fake_type.empty())
                            proxyStr += "&headerType=" + urlEncode(fake_type);
                        if(!host.empty())
                            proxyStr += "&host=" + urlEncode(host);
                        proxyStr += "&path=" + urlEncode(path.empty() ? "/" : path);
                        if(!mode.empty())
                            proxyStr += "&mode=" + urlEncode(mode);
                        break;
                    case "grpc"_hash:
                        proxyStr += "&serviceName=" + urlEncode(path);
                        proxyStr += "&grpc-service-name=" + urlEncode(path);
                        if(!mode.empty())
                            proxyStr += "&mode=" + urlEncode(mode);
                        if(!public_key.empty())
                            proxyStr += "&pbk=" + urlEncode(public_key);
                        if(!short_id.empty())
                            proxyStr += "&sid=" + urlEncode(short_id);
                        if(!spider_x.empty())
                            proxyStr += "&spx=" + urlEncode(spider_x);
                        break;
                    case "quic"_hash:
                        if(!fake_type.empty())
                            proxyStr += "&headerType=" + fake_type;
                        proxyStr += "&quicSecurity=" + (host.empty() ? sni : host);
                        proxyStr += "&key=" + path;
                        break;
                    default:
                        break;
                }
            }
            if(tlssecure)
            {
                if(tls.empty() || tls == "none")
                    proxyStr += "&security=tls";
                if(!sni.empty())
                    proxyStr += "&sni=" + sni;
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        default:
            continue;
        }
        allLinks += proxyStr + "\n";
    }

    if(ext.nodelist)
        return allLinks;
    else
        return base64Encode(allLinks);
}

std::string proxyToSSSub(std::string base_conf, std::vector<Proxy> &nodes, extra_settings &ext)
{
    using namespace rapidjson_ext;
    rapidjson::Document base;

    auto &alloc = base.GetAllocator();

    base_conf = trimWhitespace(base_conf);
    if(base_conf.empty())
        base_conf = "{}";
    rapidjson::ParseResult result = base.Parse(base_conf.data());
    if (!result)
        writeLog(0, std::string("SIP008 base loader failed with error: ") + rapidjson::GetParseError_En(result.Code()) + " (" + std::to_string(result.Offset()) + ")", LOG_LEVEL_ERROR);

    rapidjson::Value proxies(rapidjson::kArrayType);
    for(Proxy &x : nodes)
    {
        std::string &remark = x.Remark;
        std::string &hostname = x.Hostname;
        std::string &password = x.Password;
        std::string &method = x.EncryptMethod;
        std::string &plugin = x.Plugin;
        std::string &pluginopts = x.PluginOption;
        std::string &protocol = x.Protocol;
        std::string &obfs = x.OBFS;

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            if(plugin == "simple-obfs")
                plugin = "obfs-local";
            break;
        case ProxyType::ShadowsocksR:
            if(std::find(ss_ciphers.begin(), ss_ciphers.end(), method) == ss_ciphers.end() || protocol != "origin" || obfs != "plain")
                continue;
            break;
        default:
            continue;
        }
        rapidjson::Value proxy(rapidjson::kObjectType);
        proxy.CopyFrom(base, alloc)
        | AddMemberOrReplace("remarks", rapidjson::Value(remark.c_str(), remark.size()), alloc)
        | AddMemberOrReplace("server", rapidjson::Value(hostname.c_str(), hostname.size()), alloc)
        | AddMemberOrReplace("server_port", rapidjson::Value(x.Port), alloc)
        | AddMemberOrReplace("method", rapidjson::Value(method.c_str(), method.size()), alloc)
        | AddMemberOrReplace("password", rapidjson::Value(password.c_str(), password.size()), alloc)
        | AddMemberOrReplace("plugin", rapidjson::Value(plugin.c_str(), plugin.size()), alloc)
        | AddMemberOrReplace("plugin_opts", rapidjson::Value(pluginopts.c_str(), pluginopts.size()), alloc);
        proxies.PushBack(proxy, alloc);
    }
    return proxies | SerializeObject();
}

std::string proxyToQuan(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    INIReader ini;
    ini.store_any_line = true;
    if(!ext.nodelist && ini.parse(base_conf) != 0)
    {
        writeLog(0, "Quantumult base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    proxyToQuan(nodes, ini, ruleset_content_array, extra_proxy_group, ext);

    if(ext.nodelist)
    {
        string_array allnodes;
        std::string allLinks;
        ini.get_all("SERVER", "{NONAME}", allnodes);
        if(!allnodes.empty())
            allLinks = join(allnodes, "\n");
        return base64Encode(allLinks);
    }
    return ini.to_string();
}

void proxyToQuan(std::vector<Proxy> &nodes, INIReader &ini, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    std::string proxyStr;
    std::vector<Proxy> nodelist;
    string_array remarks_list;

    ini.set_current_section("SERVER");
    ini.erase_section();
    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }

        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, &method = x.EncryptMethod, &password = x.Password, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &edge = x.Edge, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &plugin = x.Plugin, &pluginopts = x.PluginOption, &username = x.Username;
        std::string port = std::to_string(x.Port);
        bool &tlssecure = x.TLSSecure;
        tribool scv;

        switch(x.Type)
        {
        case ProxyType::VMess:
            scv = ext.skip_cert_verify;
            scv.define(x.AllowInsecure);

            if(method == "auto")
                method = "chacha20-ietf-poly1305";
            proxyStr = x.Remark + " = vmess, " + hostname + ", " + port + ", " + method + ", \"" + id + "\", group=" + x.Group;
            if(tlssecure)
            {
                proxyStr += ", over-tls=true, tls-host=" + host;
                if(!scv.is_undef())
                    proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
            }
            if(transproto == "ws")
            {
                proxyStr += ", obfs=ws, obfs-path=\"" + path + "\", obfs-header=\"Host: " + host;
                if(!edge.empty())
                    proxyStr += "[Rr][Nn]Edge: " + edge;
                proxyStr += "\"";
            }

            if(ext.nodelist)
                proxyStr = "vmess://" + urlSafeBase64Encode(proxyStr);
            break;
        case ProxyType::ShadowsocksR:
            if(ext.nodelist)
            {
                proxyStr = "ssr://" + urlSafeBase64Encode(hostname + ":" + port + ":" + protocol + ":" + method + ":" + obfs + ":" + urlSafeBase64Encode(password) \
                           + "/?group=" + urlSafeBase64Encode(x.Group) + "&remarks=" + urlSafeBase64Encode(x.Remark) \
                           + "&obfsparam=" + urlSafeBase64Encode(obfsparam) + "&protoparam=" + urlSafeBase64Encode(protoparam));
            }
            else
            {
                proxyStr = x.Remark + " = shadowsocksr, " + hostname + ", " + port + ", " + method + ", \"" + password + "\", group=" + x.Group + ", protocol=" + protocol + ", obfs=" + obfs;
                if(!protoparam.empty())
                    proxyStr += ", protocol_param=" + protoparam;
                if(!obfsparam.empty())
                    proxyStr += ", obfs_param=" + obfsparam;
            }
            break;
        case ProxyType::Shadowsocks:
            if(ext.nodelist)
            {
                proxyStr = "ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname + ":" + port;
                if(!plugin.empty() && !pluginopts.empty())
                {
                    proxyStr += "/?plugin=" + urlEncode(plugin + ";" + pluginopts);
                }
                proxyStr += "&group=" + urlSafeBase64Encode(x.Group) + "#" + urlEncode(x.Remark);
            }
            else
            {
                proxyStr = x.Remark + " = shadowsocks, " + hostname + ", " + port + ", " + method + ", \"" + password + "\", group=" + x.Group;
                if(plugin == "obfs-local" && !pluginopts.empty())
                {
                    proxyStr += ", " + replaceAllDistinct(pluginopts, ";", ", ");
                }
            }
            break;
        case ProxyType::HTTP:
        case ProxyType::HTTPS:
            proxyStr = x.Remark + " = http, upstream-proxy-address=" + hostname + ", upstream-proxy-port=" + port + ", group=" + x.Group;
            if(!username.empty() && !password.empty())
                proxyStr += ", upstream-proxy-auth=true, upstream-proxy-username=" + username + ", upstream-proxy-password=" + password;
            else
                proxyStr += ", upstream-proxy-auth=false";

            if(tlssecure)
            {
                proxyStr += ", over-tls=true";
                if(!host.empty())
                    proxyStr += ", tls-host=" + host;
                if(!scv.is_undef())
                    proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
            }

            if(ext.nodelist)
                proxyStr = "http://" + urlSafeBase64Encode(proxyStr);
            break;
        case ProxyType::SOCKS5:
            proxyStr = x.Remark + " = socks, upstream-proxy-address=" + hostname + ", upstream-proxy-port=" + port + ", group=" + x.Group;
            if(!username.empty() && !password.empty())
                proxyStr += ", upstream-proxy-auth=true, upstream-proxy-username=" + username + ", upstream-proxy-password=" + password;
            else
                proxyStr += ", upstream-proxy-auth=false";

            if(tlssecure)
            {
                proxyStr += ", over-tls=true";
                if(!host.empty())
                    proxyStr += ", tls-host=" + host;
                if(!scv.is_undef())
                    proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
            }

            if(ext.nodelist)
                proxyStr = "socks://" + urlSafeBase64Encode(proxyStr);
            break;
        default:
            continue;
        }

        ini.set("{NONAME}", proxyStr);
        remarks_list.emplace_back(x.Remark);
        nodelist.emplace_back(x);
    }

    if(ext.nodelist)
        return;

    ini.set_current_section("POLICY");
    ini.erase_section();

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        string_array filtered_nodelist;
        std::string type;
        std::string singlegroup;
        std::string name, proxies;

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::Fallback:
            type = "static";
            break;
        case ProxyGroupType::URLTest:
            type = "auto";
            break;
        case ProxyGroupType::LoadBalance:
            type = "balance, round-robin";
            break;
        case ProxyGroupType::SSID:
            {
                singlegroup = x.Name + " : wifi = " + x.Proxies[0];
                std::string content, celluar, celluar_matcher = R"(^(.*?),?celluar\s?=\s?(.*?)(,.*)$)", rem_a, rem_b;
                for(auto iter = x.Proxies.begin() + 1; iter != x.Proxies.end(); iter++)
                {
                    if(regGetMatch(*iter, celluar_matcher, 4, 0, &rem_a, &celluar, &rem_b))
                    {
                        content += *iter + "\n";
                        continue;
                    }
                    content += rem_a + rem_b + "\n";
                }
                if(!celluar.empty())
                    singlegroup += ", celluar = " + celluar;
                singlegroup += "\n" + replaceAllDistinct(trimOf(content, ','), ",", "\n");
                ini.set("{NONAME}", base64Encode(singlegroup)); //insert order
            }
            continue;
        default:
            continue;
        }

        for(const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if(filtered_nodelist.empty())
            filtered_nodelist.emplace_back("direct");

        if(filtered_nodelist.size() < 2) // force groups with 1 node to be static
            type = "static";

        proxies = join(filtered_nodelist, "\n");

        singlegroup = x.Name + " : " + type;
        if(type == "static")
            singlegroup += ", " + filtered_nodelist[0];
        singlegroup += "\n" + proxies + "\n";
        ini.set("{NONAME}", base64Encode(singlegroup));
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, -2, ext.overwrite_original_rules, "");
}

std::string proxyToQuanX(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    INIReader ini;
    ini.store_any_line = true;
    ini.add_direct_save_section("general");
    ini.add_direct_save_section("dns");
    ini.add_direct_save_section("rewrite_remote");
    ini.add_direct_save_section("rewrite_local");
    ini.add_direct_save_section("task_local");
    ini.add_direct_save_section("mitm");
    ini.add_direct_save_section("server_remote");
    if(!ext.nodelist && ini.parse(base_conf) != 0)
    {
        writeLog(0, "QuantumultX base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    proxyToQuanX(nodes, ini, ruleset_content_array, extra_proxy_group, ext);

    if(ext.nodelist)
    {
        string_array allnodes;
        std::string allLinks;
        ini.get_all("server_local", "{NONAME}", allnodes);
        if(!allnodes.empty())
            allLinks = join(allnodes, "\n");
        return allLinks;
    }
    return ini.to_string();
}

void proxyToQuanX(std::vector<Proxy> &nodes, INIReader &ini, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    std::string proxyStr;
    tribool udp, tfo, scv, tls13;
    std::vector<Proxy> nodelist;
    string_array remarks_list;

    ini.set_current_section("server_local");
    ini.erase_section();
    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }

        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, &method = x.EncryptMethod, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &password = x.Password, &plugin = x.Plugin, &pluginopts = x.PluginOption, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &username = x.Username, &uuid = x.UUID, &sni = x.SNI, &publickey = x.PublicKey, &shortid = x.ShortID, &flow = x.Flow;
        std::string port = std::to_string(x.Port);
        bool &tlssecure = x.TLSSecure;

        udp = ext.udp;
        tfo = ext.tfo;
        scv = ext.skip_cert_verify;
        tls13 = ext.tls13;
        udp.define(x.UDP);
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);
        tls13.define(x.TLS13);

        switch(x.Type)
        {
        case ProxyType::VMess:
            if(method == "auto")
                method = "chacha20-ietf-poly1305";
            proxyStr = "vmess = " + hostname + ":" + port + ", method=" + method + ", password=" + id;
            if (x.AlterId != 0)
                proxyStr += ", aead=false";
            if(tlssecure && !tls13.is_undef())
                proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
            if(transproto == "ws")
            {
                if(tlssecure)
                    proxyStr += ", obfs=wss";
                else
                    proxyStr += ", obfs=ws";
                proxyStr += ", obfs-host=" + host + ", obfs-uri=" + path;
            }
            else if(transproto == "http")
            {
                proxyStr += ", obfs=http";
                if(!host.empty())
                    proxyStr += ", obfs-host=" + host;
                if(!path.empty())
                    proxyStr += ", obfs-uri=" + path;
            }
            else if(tlssecure)
                proxyStr += ", obfs=over-tls, obfs-host=" + host;
            if(transproto == "ws" && !x.WsEarlyDataHeaderName.empty())
                proxyStr += ", early-data-header-name=" + x.WsEarlyDataHeaderName;
            if(transproto == "ws" && x.WsMaxEarlyData > 0)
                proxyStr += ", max-early-data=" + std::to_string(x.WsMaxEarlyData);
            if(tlssecure && !publickey.empty())
            {
                proxyStr += ", reality-base64-pubkey=" + publickey;
                if(!shortid.empty())
                    proxyStr += ", reality-hex-shortid=" + shortid;
            }
            if(tlssecure && !x.Fingerprint.empty())
                proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
            if(tlssecure && !x.TLSPubkeySha256.empty())
                proxyStr += ", tls-pubkey-sha256=" + x.TLSPubkeySha256;
            if(tlssecure && !x.AlpnList.empty())
                proxyStr += ", tls-alpn=" + alpnListToHex(x.AlpnList);
            break;
        case ProxyType::Shadowsocks:
            proxyStr = "shadowsocks = " + hostname + ":" + port + ", method=" + method + ", password=" + password;
            if(!plugin.empty())
            {
                switch(hash_(plugin))
                {
                    case "simple-obfs"_hash:
                    case "obfs-local"_hash:
                        if(!pluginopts.empty())
                            proxyStr += ", " + replaceAllDistinct(pluginopts, ";", ", ");
                        if(pluginopts.find("over-tls") != std::string::npos)
                            tlssecure = true;
                        break;
                    case "v2ray-plugin"_hash:
                        pluginopts = replaceAllDistinct(pluginopts, ";", "&");
                        plugin = getUrlArg(pluginopts, "mode") == "websocket" ? "ws" : "";
                        host = getUrlArg(pluginopts, "host");
                        path = getUrlArg(pluginopts, "path");
                        tlssecure = pluginopts.find("tls") != std::string::npos;
                        if(tlssecure && plugin == "ws")
                            plugin += 's';
                        proxyStr += ", obfs=" + plugin;
                        if(!host.empty())
                            proxyStr += ", obfs-host=" + host;
                        if(!path.empty())
                            proxyStr += ", obfs-uri=" + path;
                        break;
                    default: continue;
                }
            }
            if(tlssecure)
            {
                if(!tls13.is_undef())
                    proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
                if(!publickey.empty())
                {
                    proxyStr += ", reality-base64-pubkey=" + publickey;
                    if(!shortid.empty())
                        proxyStr += ", reality-hex-shortid=" + shortid;
                }
                if(!x.Fingerprint.empty())
                    proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
                if(!x.TLSPubkeySha256.empty())
                    proxyStr += ", tls-pubkey-sha256=" + x.TLSPubkeySha256;
                if(!x.AlpnList.empty())
                    proxyStr += ", tls-alpn=" + alpnListToHex(x.AlpnList);
            }
            if(!x.UDPoverTCP.is_undef() && x.UDPoverTCP.get())
            {
                if(x.UDPOverTCPVersion == 1)
                    proxyStr += ", udp-over-tcp=sp.v1";
                else if(x.UDPOverTCPVersion == 2)
                    proxyStr += ", udp-over-tcp=sp.v2";
                else
                    proxyStr += ", udp-over-tcp=true";
            }
            break;
        case ProxyType::ShadowsocksR:
            proxyStr = "shadowsocks = " + hostname + ":" + port + ", method=" + method + ", password=" + password + ", ssr-protocol=" + protocol;
            if(!protoparam.empty())
                proxyStr += ", ssr-protocol-param=" + protoparam;
            proxyStr += ", obfs=" + obfs;
            if(!obfsparam.empty())
                proxyStr += ", obfs-host=" + obfsparam;
            break;
        case ProxyType::HTTP:
        case ProxyType::HTTPS:
            proxyStr = "http = " + hostname + ":" + port + ", username=" + (username.empty() ? "none" : username) + ", password=" + (password.empty() ? "none" : password);
            if(tlssecure)
            {
                proxyStr += ", over-tls=true";
                if(!sni.empty())
                    proxyStr += ", tls-host=" + sni;
                else if(!x.ServerName.empty())
                    proxyStr += ", tls-host=" + x.ServerName;
                else if(!host.empty())
                    proxyStr += ", tls-host=" + host;
                if(!publickey.empty())
                {
                    proxyStr += ", reality-base64-pubkey=" + publickey;
                    if(!shortid.empty())
                        proxyStr += ", reality-hex-shortid=" + shortid;
                }
                if(!tls13.is_undef())
                    proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
                if(!x.Fingerprint.empty())
                    proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
                if(!x.TLSPubkeySha256.empty())
                    proxyStr += ", tls-pubkey-sha256=" + x.TLSPubkeySha256;
                if(!x.AlpnList.empty())
                    proxyStr += ", tls-alpn=" + alpnListToHex(x.AlpnList);
            }
            else
            {
                proxyStr += ", over-tls=false";
            }
            break;
        case ProxyType::Trojan:
            proxyStr = "trojan = " + hostname + ":" + port + ", password=" + password;
            if(tlssecure)
            {
                if(transproto == "ws")
                {
                    proxyStr += ", obfs=wss, obfs-host=" + host + ", obfs-uri=" + path;
                    if(!publickey.empty())
                    {
                        proxyStr += ", reality-base64-pubkey=" + publickey;
                        if(!shortid.empty())
                            proxyStr += ", reality-hex-shortid=" + shortid;
                    }
                }
                else
                {
                    proxyStr += ", over-tls=true";
                    if(!sni.empty())
                        proxyStr += ", tls-host=" + sni;
                    else if(!x.ServerName.empty())
                        proxyStr += ", tls-host=" + x.ServerName;
                    else if(!host.empty())
                        proxyStr += ", tls-host=" + host;
                    if(!publickey.empty())
                    {
                        proxyStr += ", reality-base64-pubkey=" + publickey;
                        if(!shortid.empty())
                            proxyStr += ", reality-hex-shortid=" + shortid;
                    }
                }
                if(!tls13.is_undef())
                    proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
                if(!x.Fingerprint.empty())
                    proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
                if(!x.TLSPubkeySha256.empty())
                    proxyStr += ", tls-pubkey-sha256=" + x.TLSPubkeySha256;
                if(!x.AlpnList.empty())
                    proxyStr += ", tls-alpn=" + alpnListToHex(x.AlpnList);
            }
            else
            {
                proxyStr += ", over-tls=false";
            }
            break;
        case ProxyType::SOCKS5:
            proxyStr = "socks5 = " + hostname + ":" + port;
            if(!username.empty() && !password.empty())
                proxyStr += ", username=" + username + ", password=" + password;
            if(tlssecure)
            {
                proxyStr += ", over-tls=true";
                if(!sni.empty())
                    proxyStr += ", tls-host=" + sni;
                else if(!host.empty())
                    proxyStr += ", tls-host=" + host;
                if(!publickey.empty())
                {
                    proxyStr += ", reality-base64-pubkey=" + publickey;
                    if(!shortid.empty())
                        proxyStr += ", reality-hex-shortid=" + shortid;
                }
                if(!tls13.is_undef())
                    proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
                if(!x.Fingerprint.empty())
                    proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
                if(!x.TLSPubkeySha256.empty())
                    proxyStr += ", tls-pubkey-sha256=" + x.TLSPubkeySha256;
                if(!x.AlpnList.empty())
                    proxyStr += ", tls-alpn=" + alpnListToHex(x.AlpnList);
            }
            else
            {
                proxyStr += ", over-tls=false";
            }
            break;
        case ProxyType::VLESS:
            method = "none";
            proxyStr = "vless = " + hostname + ":" + port + ", method=" + method + ", password=" + uuid;
            if(tlssecure && !tls13.is_undef())
                proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
            if(transproto == "ws")
            {
                if(tlssecure)
                    proxyStr += ", obfs=wss";
                else
                    proxyStr += ", obfs=ws";
                if(tlssecure && !publickey.empty() && !sni.empty())
                    proxyStr += ", obfs-host=" + sni;
                else if(!host.empty())
                    proxyStr += ", obfs-host=" + host;
                if(!path.empty())
                    proxyStr += ", obfs-uri=" + path;
                if(tlssecure && !publickey.empty() && !sni.empty())
                {
                    proxyStr += ", reality-base64-pubkey=" + publickey;
                    if(!shortid.empty())
                        proxyStr += ", reality-hex-shortid=" + shortid;
                }
            }
            else if(transproto == "http")
            {
                proxyStr += ", obfs=http";
                if(!host.empty())
                    proxyStr += ", obfs-host=" + host;
                if(!path.empty())
                        proxyStr += ", obfs-uri=" + path;
            }
            else if(transproto == "tcp")
            {
                if(tlssecure)
                {
                    proxyStr += ", obfs=over-tls";
                    if(!sni.empty())
                        proxyStr += ", obfs-host=" + sni;
                    else if(!host.empty())
                        proxyStr += ", obfs-host=" + host;
                    if(!publickey.empty())
                    {
                        proxyStr += ", reality-base64-pubkey=" + publickey;
                        if(!shortid.empty())
                            proxyStr += ", reality-hex-shortid=" + shortid;
                    }
                    if(!flow.empty())
                        proxyStr += ", vless-flow=" + flow;
                }
            }
            else if(tlssecure)
            {
                proxyStr += ", obfs=over-tls";
                if(!sni.empty())
                    proxyStr += ", obfs-host=" + sni;
            }
            if(x.AlterId != 0)
                proxyStr += ", aead=false";
            if(tlssecure && !x.Fingerprint.empty())
                proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
            if(tlssecure && !x.TLSPubkeySha256.empty())
                proxyStr += ", tls-pubkey-sha256=" + x.TLSPubkeySha256;
            if(tlssecure && !x.AlpnList.empty())
                proxyStr += ", tls-alpn=" + alpnListToHex(x.AlpnList);
            break;
        case ProxyType::Hysteria2:
            // Quantumult X 1.9.0+ hysteria2 syntax
            proxyStr = "hysteria2=" + hostname + ":" + port + ", password=" + password;
            if(!x.SNI.empty())
                proxyStr += ", tls-host=" + x.SNI;
            else if(!host.empty())
                proxyStr += ", tls-host=" + host;
            if(x.DownSpeed > 0)
                proxyStr += ", download-bandwidth=" + std::to_string(x.DownSpeed);
            else if(!x.Down.empty())
                proxyStr += ", download-bandwidth=" + x.Down;
            if(!x.GeckoPassword.empty())
                proxyStr += ", gecko-password=" + x.GeckoPassword;
            else if(toLower(x.OBFS) == "gecko" && !x.OBFSParam.empty())
                proxyStr += ", gecko-password=" + x.OBFSParam;
            else if(toLower(x.OBFS) == "salamander" && !x.OBFSParam.empty())
                proxyStr += ", salamander-password=" + x.OBFSParam;
            if(!x.Ports.empty())
                proxyStr += ", port-hopping=" + x.Ports;
            if(x.HopInterval > 0)
                proxyStr += ", port-hopping-interval=" + std::to_string(x.HopInterval);
            if(!x.Fingerprint.empty())
                proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
            if(!x.TLSPubkeySha256.empty())
                proxyStr += ", tls-pubkey-sha256=" + x.TLSPubkeySha256;
            if(!scv.is_undef())
                proxyStr += ", tls-verification=" + scv.reverse().get_str();
            break;
        case ProxyType::AnyTLS:
            proxyStr = "anytls = " + hostname + ":" + port + ", password=" + password;
            proxyStr += ", over-tls=true";
            if (!x.SNI.empty())
                proxyStr += ", tls-host=" + x.SNI;
            else if(!host.empty())
                proxyStr += ", tls-host=" + host;
            if(!publickey.empty())
            {
                proxyStr += ", reality-base64-pubkey=" + publickey;
                if(!shortid.empty())
                    proxyStr += ", reality-hex-shortid=" + shortid;
            }
            if(!x.Reuse.is_undef())
                proxyStr += ", reuse=" + x.Reuse.get_str();
            if(!x.Fingerprint.empty())
                proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
            if(!x.TLSPubkeySha256.empty())
                proxyStr += ", tls-pubkey-sha256=" + x.TLSPubkeySha256;
            if(!x.AlpnList.empty())
                proxyStr += ", tls-alpn=" + alpnListToHex(x.AlpnList);
            break;
        case ProxyType::Mieru:
            // Quantumult X mieru: single TCP endpoint only, no port hopping and no UDP transport
            if(x.Port == 0 || !x.Ports.empty() || !x.PortRange.empty() || toLower(transproto) != "tcp")
                continue;
            proxyStr = "mieru = " + hostname + ":" + port + ", username=" + username + ", password=" + password;
            if(tlssecure)
            {
                proxyStr += ", over-tls=true";
                if(!sni.empty())
                    proxyStr += ", tls-host=" + sni;
                else if(!x.ServerName.empty())
                    proxyStr += ", tls-host=" + x.ServerName;
                else if(!host.empty())
                    proxyStr += ", tls-host=" + host;
                if(!publickey.empty())
                {
                    proxyStr += ", reality-base64-pubkey=" + publickey;
                    if(!shortid.empty())
                        proxyStr += ", reality-hex-shortid=" + shortid;
                }
                if(!x.Fingerprint.empty())
                    proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
                if(!x.TLSPubkeySha256.empty())
                    proxyStr += ", tls-pubkey-sha256=" + x.TLSPubkeySha256;
                if(!x.AlpnList.empty())
                    proxyStr += ", tls-alpn=" + alpnListToHex(x.AlpnList);
            }
            if(!x.UDP.is_undef() && x.UDP.get())
                proxyStr += ", udp-over-tcp=true";
            break;
        default:
            continue;
        }
        if(!tfo.is_undef())
            proxyStr += ", fast-open=" + tfo.get_str();
        if(!udp.is_undef())
            proxyStr += ", udp-relay=" + udp.get_str();
        if(tlssecure && !scv.is_undef() && x.Type != ProxyType::ShadowsocksR && x.Type != ProxyType::Hysteria2)
            proxyStr += ", tls-verification=" + scv.reverse().get_str();
        proxyStr += ", tag=" + x.Remark;

        ini.set("{NONAME}", proxyStr);
        remarks_list.emplace_back(x.Remark);
        nodelist.emplace_back(x);
    }

    if(ext.nodelist)
        return;

    string_multimap original_groups;
    ini.set_current_section("policy");
    ini.get_items(original_groups);
    ini.erase_section();

    // QuantumultX spells the icon "img-url"; "icon-url" is accepted as a fallback.
    std::map<std::string, std::string> original_group_icons;
    for(const auto &item : original_groups)
    {
        const std::string &data = item.second;
        std::string::size_type cpos = data.find(',');
        if(cpos == std::string::npos)
            continue;
        std::string icon = group_icon::extract(data);
        std::string name = trim(data.substr(0, cpos));
        if(!icon.empty() && original_group_icons.find(name) == original_group_icons.end())
            original_group_icons[name] = std::move(icon);
    }
    auto resolveGroupIcon = [&original_group_icons](const ProxyGroupConfig &group) -> std::string
    {
        if(!group.Icon.empty())
            return group.Icon;
        auto iter = original_group_icons.find(group.Name);
        return iter == original_group_icons.end() ? "" : iter->second;
    };

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        std::string type;
        string_array filtered_nodelist;

        switch(x.Type)
        {
        case ProxyGroupType::Select:
            type = "static";
            break;
        case ProxyGroupType::URLTest:
            type = "url-latency-benchmark";
            break;
        case ProxyGroupType::Fallback:
            type = "available";
            break;
        case ProxyGroupType::LoadBalance:
            type = "round-robin";
            break;
        case ProxyGroupType::SSID:
            type = "ssid";
            for(const auto & proxy : x.Proxies)
                filtered_nodelist.emplace_back(replaceAllDistinct(proxy, "=", ":"));
            break;
        default:
            continue;
        }

        if(x.Type != ProxyGroupType::SSID)
        {
            for(const auto &y : x.Proxies)
                groupGenerate(y, nodelist, filtered_nodelist, true, ext);

            if(filtered_nodelist.empty())
                filtered_nodelist.emplace_back("direct");

            if(filtered_nodelist.size() < 2) // force groups with 1 node to be static
                type = "static";
        }

        std::string proxies = join(filtered_nodelist, ", ");

        std::string singlegroup = type + "=" + x.Name + ", " + proxies;
        if(x.Type != ProxyGroupType::Select && x.Type != ProxyGroupType::SSID)
        {
            singlegroup += ", check-interval=" + std::to_string(x.Interval);
            if(x.Tolerance > 0)
                singlegroup += ", tolerance=" + std::to_string(x.Tolerance);
        }
        {
            std::string icon_url = resolveGroupIcon(x);
            if(!icon_url.empty())
                singlegroup += ", img-url=" + icon_url;
        }
        ini.set("{NONAME}", singlegroup);
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, -1, ext.overwrite_original_rules, ext.managed_config_prefix);
}

std::string proxyToSSD(std::vector<Proxy> &nodes, std::string &group, std::string &userinfo, extra_settings &ext)
{
    rapidjson::StringBuffer sb;
    rapidjson::Writer<rapidjson::StringBuffer> writer(sb);
    int index = 0;

    if(group.empty())
        group = "SSD";

    writer.StartObject();
    writer.Key("airport");
    writer.String(group.data());
    writer.Key("port");
    writer.Int(1);
    writer.Key("encryption");
    writer.String("aes-128-gcm");
    writer.Key("password");
    writer.String("password");
    if(!userinfo.empty())
    {
        std::string data = replaceAllDistinct(userinfo, "; ", "&");
        std::string upload = getUrlArg(data, "upload"), download = getUrlArg(data, "download"), total = getUrlArg(data, "total"), expiry = getUrlArg(data, "expire");
        double used = (to_number(upload, 0.0) + to_number(download, 0.0)) / std::pow(1024, 3) * 1.0, tot = to_number(total, 0.0) / std::pow(1024, 3) * 1.0;
        writer.Key("traffic_used");
        writer.Double(used);
        writer.Key("traffic_total");
        writer.Double(tot);
        if(!expiry.empty())
        {
            const time_t rawtime = to_int(expiry);
            char buffer[30];
            struct tm *dt = localtime(&rawtime);
            strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M", dt);
            writer.Key("expiry");
            writer.String(buffer);
        }
    }
    writer.Key("servers");
    writer.StartArray();

    for(Proxy &x : nodes)
    {
        std::string &hostname = x.Hostname, &password = x.Password, &method = x.EncryptMethod, &plugin = x.Plugin, &pluginopts = x.PluginOption, &protocol = x.Protocol, &obfs = x.OBFS;

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            if(plugin == "obfs-local")
                plugin = "simple-obfs";
            writer.StartObject();
            writer.Key("server");
            writer.String(hostname.data());
            writer.Key("port");
            writer.Int(x.Port);
            writer.Key("encryption");
            writer.String(method.data());
            writer.Key("password");
            writer.String(password.data());
            writer.Key("plugin");
            writer.String(plugin.data());
            writer.Key("plugin_options");
            writer.String(pluginopts.data());
            writer.Key("remarks");
            writer.String(x.Remark.data());
            writer.Key("id");
            writer.Int(index);
            writer.EndObject();
            break;
        case ProxyType::ShadowsocksR:
            if(std::count(ss_ciphers.begin(), ss_ciphers.end(), method) > 0 && protocol == "origin" && obfs == "plain")
            {
                writer.StartObject();
                writer.Key("server");
                writer.String(hostname.data());
                writer.Key("port");
                writer.Int(x.Port);
                writer.Key("encryption");
                writer.String(method.data());
                writer.Key("password");
                writer.String(password.data());
                writer.Key("remarks");
                writer.String(x.Remark.data());
                writer.Key("id");
                writer.Int(index);
                writer.EndObject();
                break;
            }
            else
                continue;
        default:
            continue;
        }
        index++;
    }
    writer.EndArray();
    writer.EndObject();
    return "ssd://" + base64Encode(sb.GetString());
}

std::string proxyToMellow(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    INIReader ini;
    ini.store_any_line = true;
    if(ini.parse(base_conf) != 0)
    {
        writeLog(0, "Mellow base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    proxyToMellow(nodes, ini, ruleset_content_array, extra_proxy_group, ext);

    return ini.to_string();
}

void proxyToMellow(std::vector<Proxy> &nodes, INIReader &ini, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    std::string proxy;
    std::string username, password, method;
    std::string plugin, pluginopts;
    std::string id, aid, transproto, faketype, host, path, quicsecure, quicsecret, tlssecure;
    std::string url;
    tribool tfo, scv;
    std::vector<Proxy> nodelist;
    string_array vArray, remarks_list;

    ini.set_current_section("Endpoint");

    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }

        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, port = std::to_string(x.Port);

        tfo = ext.tfo;
        scv = ext.skip_cert_verify;
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            if(!x.Plugin.empty())
                continue;
            method = x.EncryptMethod;
            password = x.Password;
            proxy = x.Remark + ", ss, ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname + ":" + port;
            break;
        case ProxyType::VMess:
            id = x.UserId;
            transproto = x.TransferProtocol;
            host = x.Host;
            path = x.Path;
            quicsecure = x.QUICSecure;
            quicsecret = x.QUICSecret;
            tlssecure = x.TLSSecure ? "true" : "false";
            proxy = x.Remark + ", vmess1, vmess1://" + id + "@" + hostname + ":" + port;
            if(!path.empty())
                proxy += path;
            proxy += "?network=" + transproto;
            switch(hash_(transproto))
            {
            case "ws"_hash:
                proxy += "&ws.host=" + urlEncode(host);
                break;
            case "http"_hash:
                if(!host.empty())
                    proxy += "&http.host=" + urlEncode(host);
                break;
            case "quic"_hash:
                if(!quicsecure.empty())
                    proxy += "&quic.security=" + quicsecure + "&quic.key=" + quicsecret;
                break;
            case "kcp"_hash:
            case "tcp"_hash:
                break;
            }
            proxy += "&tls=" + tlssecure;
            if(tlssecure == "true")
            {
                if(!host.empty())
                    proxy += "&tls.servername=" + urlEncode(host);
            }
            if(!scv.is_undef())
                proxy += "&tls.allowinsecure=" + scv.get_str();
            if(!tfo.is_undef())
                proxy += "&sockopt.tcpfastopen=" + tfo.get_str();
            break;
        case ProxyType::SOCKS5:
            username = x.Username;
            password = x.Password;
            proxy = x.Remark + ", builtin, socks, address=" + hostname + ", port=" + port + ", user=" + username + ", pass=" + password;
            break;
        case ProxyType::HTTP:
            username = x.Username;
            password = x.Password;
            proxy = x.Remark + ", builtin, http, address=" + hostname + ", port=" + port + ", user=" + username + ", pass=" + password;
            break;
        default:
            continue;
        }

        ini.set("{NONAME}", proxy);
        remarks_list.emplace_back(x.Remark);
        nodelist.emplace_back(x);
    }

    ini.set_current_section("EndpointGroup");

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        string_array filtered_nodelist;
        url.clear();
        proxy.clear();

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::URLTest:
        case ProxyGroupType::Fallback:
        case ProxyGroupType::LoadBalance:
            break;
        default:
            continue;
        }

        for(const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, false, ext);

        if(filtered_nodelist.empty())
        {
            if(remarks_list.empty())
                filtered_nodelist.emplace_back("DIRECT");
            else
                filtered_nodelist = remarks_list;
        }

        //don't process these for now
        /*
        proxy = vArray[1];
        for(std::string &x : filtered_nodelist)
            proxy += "," + x;
        if(vArray[1] == "url-test" || vArray[1] == "fallback" || vArray[1] == "load-balance")
            proxy += ",url=" + url;
        */

        proxy = x.Name + ", ";
        /*
        for(std::string &y : filtered_nodelist)
            proxy += y + ":";
        proxy = proxy.substr(0, proxy.size() - 1);
        */
        proxy += join(filtered_nodelist, ":");
        proxy += ", latency, interval=300, timeout=6"; //use hard-coded values for now

        ini.set("{NONAME}", proxy); //insert order
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, 0, ext.overwrite_original_rules, "");
}

std::string proxyToLoon(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    INIReader ini;
    std::string output_nodelist;
    std::vector<Proxy> nodelist;

    string_array remarks_list;

    ini.store_any_line = true;
    ini.add_direct_save_section("Plugin");
    if(ini.parse(base_conf) != INIREADER_EXCEPTION_NONE && !ext.nodelist)
    {
        writeLog(0, "Loon base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    ini.set_current_section("Proxy");
    ini.erase_section();

    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }
        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, &username = x.Username, &password = x.Password, &method = x.EncryptMethod, &plugin = x.Plugin, &pluginopts = x.PluginOption, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, flow = x.Flow, pk = x.PublicKey, shortId = x.ShortID;
        std::string id = (x.Type == ProxyType::VLESS) ? x.UUID : x.UserId;
        std::string sni = (x.Type == ProxyType::VLESS || x.Type == ProxyType::Hysteria2 || x.Type == ProxyType::TUIC) ? x.SNI : x.ServerName;
        std::string port = std::to_string(x.Port), aid = std::to_string(x.AlterId);
        bool &tlssecure = x.TLSSecure;

        tribool scv = ext.skip_cert_verify;
        tribool udp = x.UDP.is_undef() ? ext.udp.is_undef() ? false : ext.udp.get() : x.UDP.get();
        scv.define(x.AllowInsecure);

        std::string proxy;

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            proxy = "Shadowsocks," + hostname + "," + port + "," + method + ",\"" + password + "\"";
            if(plugin == "simple-obfs" || plugin == "obfs-local")
            {
                const std::string obfs_name = getPluginOpt(pluginopts, "obfs");
                const std::string obfs_host = getPluginOpt(pluginopts, "obfs-host");
                const std::string obfs_uri = getPluginOpt(pluginopts, "obfs-uri");
                if(!obfs_name.empty())
                    proxy += ",obfs-name=" + obfs_name;
                if(!obfs_host.empty())
                    proxy += ",obfs-host=" + obfs_host;
                if(!obfs_uri.empty())
                    proxy += ",obfs-uri=" + obfs_uri;
            }
            else if(!plugin.empty() && plugin != "shadow-tls")
                continue;
            if(!x.UDPoverTCP.is_undef())
                proxy += ",udp-over-tcp=" + x.UDPoverTCP.get_str();
            appendShadowTlsOptions(proxy, x, false);
            break;
        case ProxyType::VMess:
            proxy = "VMess," + hostname + "," + port + "," + method + ",\"" + id + "\",over-tls=" + (tlssecure ? "true" : "false");
            if(tlssecure)
            {
                if(!sni.empty())
                    proxy += ",sni=" + sni;
                else if(!host.empty())
                    proxy += ",sni=" + host;
            }
            if(host.empty())
                host = sni;
            proxy += ",alterId=" + aid;
            switch(hash_(transproto))
            {
            case "tcp"_hash:
                proxy += ",transport=tcp";
                break;
            case "ws"_hash:
                proxy += ",transport=ws,path=" + path + ",host=" + host;
                break;
            case "http"_hash:
                proxy += ",transport=http,path=" + path + ",host=" + host;
                break;
            case "xhttp"_hash: // Loon XHTTP
                proxy += ",transport=xhttp,path=" + (path.empty() ? "/" : path);
                if(!host.empty())
                    proxy += ",host=" + host;
                if(!x.GRPCMode.empty())
                    proxy += ",xhttp-mode=" + x.GRPCMode;
                appendLoonXhttpOptions(proxy, x);
                break;
            default:
                continue;
            }
            if(!pk.empty())
            {
                proxy += ",public-key=\"" + pk + "\"";
                if(!shortId.empty())
                    proxy += ",short-id=" + shortId;
            }
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            appendLoonTlsProfile(proxy, x);
            if(!x.AlpnList.empty())
                proxy += ",alpn=" + (x.AlpnList.size() > 1 ? "\"" + join(x.AlpnList, ",") + "\"" : x.AlpnList.front());
            if(!x.Fingerprint.empty() && tlssecure)
                proxy += ",tls-cert-sha256=" + x.Fingerprint;
            if(!x.TLSPubkeySha256.empty() && tlssecure)
                proxy += ",tls-pubkey-sha256=" + x.TLSPubkeySha256;
            appendShadowTlsOptions(proxy, x, false);
            break;
        case ProxyType::ShadowsocksR:
            proxy = "ShadowsocksR," + hostname + "," + port + "," + method + ",\"" + password + "\",protocol=" + protocol + ",protocol-param=" + protoparam + ",obfs=" + obfs + ",obfs-param=" + obfsparam;
            if(!udp.is_undef())
                proxy += ",udp=" + std::string(udp.get() ? "true" : "false");
            appendShadowTlsOptions(proxy, x, false);
            break;
        case ProxyType::HTTP:
            proxy = "http," + hostname + "," + port;
            if(!username.empty() && !password.empty())
                proxy += "," + (username.find(',') != std::string::npos ? "\"" + username + "\"" : username) + ",\"" + password + "\"";
            if(!x.AlwaysUseConnect.is_undef())
                proxy += ",always-use-connect=" + std::string(x.AlwaysUseConnect.get() ? "true" : "false");
            appendShadowTlsOptions(proxy, x, false);
            break;
        case ProxyType::HTTPS:
            proxy = "https," + hostname + "," + port;
            if(!username.empty() && !password.empty())
                proxy += "," + (username.find(',') != std::string::npos ? "\"" + username + "\"" : username) + ",\"" + password + "\"";
            if(!sni.empty())
                proxy += ",sni=" + sni;
            else if(!host.empty())
                proxy += ",sni=" + host;
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            appendLoonTlsProfile(proxy, x);
            if(!x.Fingerprint.empty())
                proxy += ",tls-cert-sha256=" + x.Fingerprint;
            if(!x.TLSPubkeySha256.empty())
                proxy += ",tls-pubkey-sha256=" + x.TLSPubkeySha256;
            if(!x.AlwaysUseConnect.is_undef())
                proxy += ",always-use-connect=" + std::string(x.AlwaysUseConnect.get() ? "true" : "false");
            appendShadowTlsOptions(proxy, x, false);
            break;
        case ProxyType::Trojan:
            proxy = "Trojan," + hostname + "," + port + ",\"" + password + "\"";
            if(!sni.empty())
                proxy += ",sni=" + sni;
            else if(!host.empty())
                proxy += ",sni=" + host;
            switch (hash_(transproto)) {
                case "tcp"_hash:
                    proxy += ",transport=tcp";
                    break;
                case "ws"_hash:
                    proxy += ",transport=ws,path=" + path + ",host=" + host;
                    break;
                case "http"_hash:
                    proxy += ",transport=http,path=" + path + ",host=" + host;
                    break;
                case "xhttp"_hash: // Loon XHTTP (trojan uses TLS or REALITY)
                    proxy += ",transport=xhttp,path=" + (path.empty() ? "/" : path);
                    if(!host.empty())
                        proxy += ",host=" + host;
                    if(!x.GRPCMode.empty())
                        proxy += ",xhttp-mode=" + x.GRPCMode;
                    appendLoonXhttpOptions(proxy, x);
                    break;
                default:
                    continue;
            }
            if(!pk.empty())
            {
                proxy += ",public-key=\"" + pk + "\"";
                if(!shortId.empty())
                    proxy += ",short-id=" + shortId;
            }
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            appendLoonTlsProfile(proxy, x);
            if(!x.AlpnList.empty())
                proxy += ",alpn=" + (x.AlpnList.size() > 1 ? "\"" + join(x.AlpnList, ",") + "\"" : x.AlpnList.front());
            if(!x.Fingerprint.empty())
                proxy += ",tls-cert-sha256=" + x.Fingerprint;
            if(!x.TLSPubkeySha256.empty())
                proxy += ",tls-pubkey-sha256=" + x.TLSPubkeySha256;
            break;
        case ProxyType::SOCKS5:
            proxy = "socks5," + hostname + "," + port;
            if (!username.empty() && !password.empty())
                proxy += "," + (username.find(',') != std::string::npos ? "\"" + username + "\"" : username) + ",\"" + password + "\"";
            proxy += ",over-tls=" + std::string(tlssecure ? "true" : "false");
            if (tlssecure)
            {
                if(!sni.empty())
                    proxy += ",sni=" + sni;
                else if(!host.empty())
                    proxy += ",sni=" + host;
                if(!scv.is_undef())
                    proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
                appendLoonTlsProfile(proxy, x);
                if(!x.Fingerprint.empty())
                    proxy += ",tls-cert-sha256=" + x.Fingerprint;
                if(!x.TLSPubkeySha256.empty())
                    proxy += ",tls-pubkey-sha256=" + x.TLSPubkeySha256;
            }
            appendShadowTlsOptions(proxy, x, false);
            break;
        case ProxyType::WireGuard:
            proxy = "WireGuard,interface-ip=" + x.SelfIP;
            if(!x.SelfIPv6.empty())
                proxy += ",interface-ipv6=" + x.SelfIPv6;
            proxy += ",private-key=\"" + x.PrivateKey + "\"";
            for(const auto &y : x.DnsServers)
            {
                if(isIPv4(y))
                    proxy += ",dns=" + y;
                else if(isIPv6(y))
                    proxy += ",dnsv6=" + y;
            }
            if(x.Mtu > 0)
                proxy += ",mtu=" + std::to_string(x.Mtu);
            if(x.KeepAlive > 0)
                proxy += ",keepalive=" + std::to_string(x.KeepAlive);
            if(!udp.is_undef())
                proxy += ",udp=" + std::string(udp.get() ? "true" : "false");
            proxy += ",peers=[{" + generateLoonPeer(x) + "}]";
            break;
        case ProxyType::Snell:
            // Loon supports Snell v4/v5 only (no v6 yet and no v5 QUIC Proxy mode)
            if(x.SnellVersion != 0 && (x.SnellVersion < 4 || x.SnellVersion > 5))
                continue;
            // obfs=http is the only obfuscation Loon understands
            if(!obfs.empty() && obfs != "none" && obfs != "http")
                continue;
            proxy = "Snell," + hostname + "," + port + ",\"" + password + "\"";
            proxy += ",version=" + std::to_string(x.SnellVersion == 0 ? 4 : x.SnellVersion);
            if(obfs == "http")
            {
                proxy += ",obfs=http";
                if(!host.empty())
                    proxy += ",obfs-host=" + host;
                if(!path.empty())
                    proxy += ",obfs-uri=" + path;
            }
            break;
        case ProxyType::Hysteria2:
            proxy = "Hysteria2," + hostname + "," + port + ",\"" + password + "\"";
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            if(!x.Fingerprint.empty())
                proxy += ",tls-cert-sha256=" + x.Fingerprint;
            if(!x.TLSPubkeySha256.empty())
                proxy += ",tls-pubkey-sha256=" + x.TLSPubkeySha256;
            if(!x.SNI.empty())
                proxy += ",sni=" + x.SNI;
            else if(!sni.empty())
                proxy += ",sni=" + sni;
            if(!x.AlpnList.empty())
                proxy += ",alpn=" + (x.AlpnList.size() > 1 ? "\"" + join(x.AlpnList, ",") + "\"" : x.AlpnList.front());
            if(toLower(x.OBFS) == "salamander" && !x.OBFSParam.empty())
                proxy += ",salamander-password=" + x.OBFSParam;
            if(!x.Ports.empty())
            {
                // Loon uses server-ports="20000:20100" (colon ranges, comma-separated)
                string_array port_entries;
                for(const auto &raw_entry : split(x.Ports, ",;"))
                {
                    std::string entry = trim(raw_entry);
                    if(entry.empty())
                        continue;
                    size_t dash_pos = entry.find('-');
                    if(dash_pos != std::string::npos)
                        entry = entry.substr(0, dash_pos) + ":" + entry.substr(dash_pos + 1);
                    port_entries.emplace_back(entry);
                }
                proxy += ",server-ports=\"" + join(port_entries, ",") + "\"";
            }
            if(!x.Hysteria2HopInterval.empty())
                proxy += ",hop-interval=" + x.Hysteria2HopInterval;
            else if(x.HopInterval > 0)
                proxy += ",hop-interval=" + std::to_string(x.HopInterval);
            if(!x.Down.empty())
                proxy += ",download-bandwidth=" + x.Down;
            else if(x.DownSpeed > 0)
                proxy += ",download-bandwidth=" + std::to_string(x.DownSpeed);
            break;
        case ProxyType::VLESS:
            if(flow == "xtls-rprx-vision" && transproto != "xhttp")
            {
                proxy = "VLESS," + hostname + "," + port + ",\"" + id + "\",transport=tcp,flow=" + flow + ",public-key=\"" + pk + "\",short-id=" + shortId;
                proxy += ",udp=" + std::string(udp.get() ? "true" : "false");
                proxy += ",over-tls=" + std::string(tlssecure ? "true" : "false");
                if(!sni.empty())
                    proxy += ",sni=" + sni;
                if(!scv.is_undef())
                    proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
                appendLoonTlsProfile(proxy, x);
                if(!x.Fingerprint.empty() && tlssecure)
                    proxy += ",tls-cert-sha256=" + x.Fingerprint;
                if(!x.TLSPubkeySha256.empty() && tlssecure)
                    proxy += ",tls-pubkey-sha256=" + x.TLSPubkeySha256;
                appendShadowTlsOptions(proxy, x, false);
            }
            else
            {
                proxy = "VLESS," + hostname + "," + port + ",\"" + id + "\"";
                switch(hash_(transproto))
                {
                    case "tcp"_hash:
                        proxy += ",transport=tcp";
                        if(tlssecure)
                        {
                            proxy += ",over-tls=true";
                            if(!sni.empty())
                                proxy += ",sni=" + sni;
                        }
                        break;
                    case "ws"_hash:
                        proxy += ",transport=ws,path=" + (path.empty() ? "/" : path) + ",host=" + host;
                        if(tlssecure)
                        {
                            proxy += ",over-tls=true";
                            if(!sni.empty())
                                proxy += ",sni=" + sni;
                        }
                        break;
                    case "http"_hash:
                        proxy += ",transport=http,path=" + (path.empty() ? "/" : path) + ",host=" + host;
                        if(tlssecure)
                        {
                            proxy += ",over-tls=true";
                            if(!sni.empty())
                                proxy += ",sni=" + sni;
                        }
                        break;
                    case "xhttp"_hash: // Loon XHTTP: no flow here
                        proxy += ",transport=xhttp,path=" + (path.empty() ? "/" : path);
                        if(!host.empty())
                            proxy += ",host=" + host;
                        proxy += ",over-tls=" + std::string(tlssecure ? "true" : "false");
                        if(!sni.empty())
                            proxy += ",sni=" + sni;
                        if(!pk.empty())
                        {
                            proxy += ",public-key=\"" + pk + "\"";
                            if(!shortId.empty())
                                proxy += ",short-id=" + shortId;
                        }
                        if(!x.GRPCMode.empty())
                            proxy += ",xhttp-mode=" + x.GRPCMode;
                        appendLoonXhttpOptions(proxy, x);
                        break;
                    default:
                        continue;
                }
                proxy += ",udp=" + std::string(udp.get() ? "true" : "false");
                if(!scv.is_undef())
                    proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
                appendLoonTlsProfile(proxy, x);
                if(!x.AlpnList.empty())
                    proxy += ",alpn=" + (x.AlpnList.size() > 1 ? "\"" + join(x.AlpnList, ",") + "\"" : x.AlpnList.front());
                if(!x.Fingerprint.empty() && tlssecure)
                    proxy += ",tls-cert-sha256=" + x.Fingerprint;
                if(!x.TLSPubkeySha256.empty() && tlssecure)
                    proxy += ",tls-pubkey-sha256=" + x.TLSPubkeySha256;
                appendShadowTlsOptions(proxy, x, false);
            }
            break;
        case ProxyType::AnyTLS:
            proxy = "AnyTLS," + hostname + "," + port + ",\"" + password + "\"";
            if (!x.SNI.empty())
                proxy += ",sni=" + x.SNI;
            if (!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            appendLoonTlsProfile(proxy, x);
            if(!x.Fingerprint.empty())
                proxy += ",tls-cert-sha256=" + x.Fingerprint;
            if(!x.TLSPubkeySha256.empty())
                proxy += ",tls-pubkey-sha256=" + x.TLSPubkeySha256;
            if(!pk.empty())
            {
                proxy += ",public-key=\"" + pk + "\"";
                if(!shortId.empty())
                    proxy += ",short-id=" + shortId;
            }
            if(x.IdleSessionTimeout > 0)
                proxy += ",idle-session-timeout=" + std::to_string(x.IdleSessionTimeout);
            if(x.MaxStreams > 0)
                proxy += ",max-stream-count=" + std::to_string(x.MaxStreams);
            break;
        case ProxyType::Mieru:
            // Loon mieru: single TCP endpoint only, no port hopping and no UDP transport
            if(x.Port == 0 || !x.Ports.empty() || !x.PortRange.empty() || toLower(transproto) != "tcp")
                continue;
            proxy = "mieru," + hostname + "," + port + ",\"" + username + "\",\"" + password + "\"";
            if(!x.TrafficPattern.empty())
                proxy += ",traffic-pattern=" + x.TrafficPattern; // base64, unquoted, keeps the '=' padding
            break;
        case ProxyType::Tailscale:
            proxy = "tailscale";
            if(!x.TailscaleControlURL.empty())
                proxy += ",control-url=\"" + x.TailscaleControlURL + "\"";
            if(!x.TailscaleAuthKey.empty())
                proxy += ",auth-key=\"" + x.TailscaleAuthKey + "\"";
            if(!x.Hostname.empty())
                proxy += ",hostname=" + x.Hostname;
            if(!x.TailscaleExitNode.empty())
                proxy += ",exit-node=" + x.TailscaleExitNode;
            if(!x.TailscaleAcceptRoutes.is_undef())
                proxy += ",accept-routes=" + x.TailscaleAcceptRoutes.get_str();
            if(!x.TailscaleAcceptDNS.is_undef())
                proxy += ",accept-dns=" + x.TailscaleAcceptDNS.get_str();
            if(!x.TailscaleMagicDNS.is_undef())
                proxy += ",magic-dns=" + x.TailscaleMagicDNS.get_str();
            if(!x.TailscaleAllowInbound.is_undef())
                proxy += ",allow-inbound=" + x.TailscaleAllowInbound.get_str();
            if(!x.TailscaleAdvertiseExitNode.is_undef())
                proxy += ",advertise-exit-node=" + x.TailscaleAdvertiseExitNode.get_str();
            if(!x.TailscaleExitFakeIP.is_undef())
                proxy += ",exit-fake-ip=" + x.TailscaleExitFakeIP.get_str();
            if(!x.TailscalePathMode.empty())
                proxy += ",path-mode=" + x.TailscalePathMode;
            if(x.Mtu > 0)
                proxy += ",mtu=" + std::to_string(x.Mtu);
            if(x.IdleSessionTimeout > 0)
                proxy += ",idle-session-timeout=" + std::to_string(x.IdleSessionTimeout);
            break;
        default:
            continue;
        }
        const auto supports_fast_open = [](ProxyType t)
        {
            switch(t)
            {
            case ProxyType::Shadowsocks:
            case ProxyType::ShadowsocksR:
            case ProxyType::VMess:
            case ProxyType::VLESS:
            case ProxyType::Trojan:
            case ProxyType::HTTP:
            case ProxyType::HTTPS:
            case ProxyType::SOCKS5:
            case ProxyType::Hysteria2:
            case ProxyType::AnyTLS:
            case ProxyType::Snell:
                return true;
            default:
                return false;
            }
        };
        const auto supports_udp = [](ProxyType t)
        {
            switch(t)
            {
            case ProxyType::Shadowsocks:
            case ProxyType::ShadowsocksR:
            case ProxyType::VMess:
            case ProxyType::VLESS:
            case ProxyType::Trojan:
            case ProxyType::SOCKS5:
            case ProxyType::Hysteria2:
            case ProxyType::AnyTLS:
            case ProxyType::Snell:
            case ProxyType::Tailscale:
            case ProxyType::Mieru:
                return true;
            default:
                return false;
            }
        };
        tribool node_tfo = x.TCPFastOpen;
        if(node_tfo.is_undef())
            node_tfo = ext.tfo;
        if(supports_fast_open(x.Type) && !node_tfo.is_undef())
            proxy += ",fast-open=" + std::string(node_tfo.get() ? "true" : "false");
        tribool node_udp = x.UDP;
        if(node_udp.is_undef())
            node_udp = ext.udp;
        if(supports_udp(x.Type) && proxy.find(",udp=") == std::string::npos && !node_udp.is_undef())
            proxy += ",udp=" + std::string(node_udp.get() ? "true" : "false");
        if(!x.AnyTLSBlockQUIC.is_undef())
            proxy += ",block-quic=" + x.AnyTLSBlockQUIC.get_str();
        if(!x.IPVersion.empty())
            proxy += ",ip-mode=" + x.IPVersion;
        if(!x.DnsServers.empty() && x.Type != ProxyType::WireGuard) // WireGuard's DnsServers are tunnel DNS (dns=/dnsv6=)
            proxy += ",server-dns=\"" + join(x.DnsServers, ",") + "\"";
        if(x.Type != ProxyType::Hysteria2)
        {
            // keep this block for historical output order compatibility
        }


        if(ext.nodelist)
            output_nodelist += x.Remark + " = " + proxy + "\n";
        else
        {
            ini.set("{NONAME}", x.Remark + " = " + proxy);
            nodelist.emplace_back(x);
            remarks_list.emplace_back(x.Remark);
        }
    }

    if(ext.nodelist)
        return output_nodelist;

    string_multimap original_groups;
    ini.set_current_section("Proxy Group");
    ini.get_items(original_groups);
    ini.erase_section();

    // Loon spells the icon "img-url"; "icon-url" (Surge spelling) is accepted as a
    // fallback so a Surge-style base config keeps its icons.
    std::map<std::string, std::string> original_group_icons;
    for(const auto &item : original_groups)
    {
        std::string icon = group_icon::extract(item.second);
        std::string name = trim(item.first);
        if(!icon.empty() && original_group_icons.find(name) == original_group_icons.end())
            original_group_icons[name] = std::move(icon);
    }
    auto resolveGroupIcon = [&original_group_icons](const ProxyGroupConfig &group) -> std::string
    {
        if(!group.Icon.empty())
            return group.Icon;
        auto iter = original_group_icons.find(group.Name);
        return iter == original_group_icons.end() ? "" : iter->second;
    };

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        string_array filtered_nodelist;
        std::string group, group_extra;

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::LoadBalance:
        case ProxyGroupType::URLTest:
        case ProxyGroupType::Fallback:
            break;
        case ProxyGroupType::SSID:
            if(x.Proxies.size() < 2)
                continue;
            group = x.TypeStr() + ",default=" + x.Proxies[0] + ",";
            group += join(x.Proxies.begin() + 1, x.Proxies.end(), ",");
            {
                std::string icon_url = resolveGroupIcon(x);
                if(!icon_url.empty())
                    group += ",img-url=" + icon_url;
            }
                ini.set("{NONAME}", x.Name + " = " + group); //insert order
            continue;
        default:
            continue;
        }

        for(const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if(filtered_nodelist.empty())
            filtered_nodelist.emplace_back("DIRECT");

        group = x.TypeStr() + ",";
        /*
        for(std::string &y : filtered_nodelist)
            group += "," + y;
        */
        group += join(filtered_nodelist, ",");
        if(x.Type != ProxyGroupType::Select)
        {
            group += ",url=" + x.Url + ",interval=" + std::to_string(x.Interval);
            if(x.Type == ProxyGroupType::LoadBalance)
            {
                group += ",algorithm=" + std::string(x.Strategy == BalanceStrategy::RoundRobin || x.Strategy == BalanceStrategy::StickySessions ? "round-robin" : "pcc");
                if(x.Timeout > 0)
                    group += ",max-timeout=" + std::to_string(x.Timeout);
            }
            if(x.Type == ProxyGroupType::URLTest)
            {
                if(x.Tolerance > 0)
                    group += ",tolerance=" + std::to_string(x.Tolerance);
            }
            if(x.Type == ProxyGroupType::Fallback)
                group += ",max-timeout=" + std::to_string(x.Timeout);
        }

        {
            std::string icon_url = resolveGroupIcon(x);
            if(!icon_url.empty())
                group += ",img-url=" + icon_url;
        }

        ini.set("{NONAME}", x.Name + " = " + group); //insert order
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, -4, ext.overwrite_original_rules, ext.managed_config_prefix);

    return ini.to_string();
}

static std::string formatSingBoxInterval(Integer interval)
{
    std::string result;
    if(interval >= 3600)
    {
        result += std::to_string(interval / 3600) + "h";
        interval %= 3600;
    }
    if(interval >= 60)
    {
        result += std::to_string(interval / 60) + "m";
        interval %= 60;
    }
    if(interval > 0)
        result += std::to_string(interval) + "s";
    return result;
}

static void addHeaders(rapidjson::Value &transport, const Proxy &x, rapidjson::MemoryPoolAllocator<> &allocator)
{
    rapidjson::Value headers(rapidjson::kObjectType);
    if(!x.Host.empty())
        headers.AddMember("Host", rapidjson::StringRef(x.Host.c_str()), allocator);
    if(!x.Edge.empty())
        headers.AddMember("Edge", rapidjson::StringRef(x.Edge.c_str()), allocator);
    transport.AddMember("headers", headers, allocator);
}

static rapidjson::Value buildSingBoxTransport(const Proxy& proxy, rapidjson::MemoryPoolAllocator<>& allocator)
{
    rapidjson::Value transport(rapidjson::kObjectType);
    const bool http_upgrade = !proxy.V2rayHttpUpgrade.is_undef() && proxy.V2rayHttpUpgrade.get();
    switch (hash_(proxy.TransferProtocol))
    {
        case "http"_hash:
        case "h2"_hash:
        {
            transport.AddMember("type", "http", allocator);
            if (!proxy.H2Hosts.empty())
            {
                rapidjson::Value hosts(rapidjson::kArrayType);
                for (const auto &item : proxy.H2Hosts)
                    hosts.PushBack(rapidjson::Value(item.c_str(), allocator), allocator);
                transport.AddMember("host", hosts, allocator);
            }
            else if (!proxy.Host.empty())
            {
                rapidjson::Value hosts(rapidjson::kArrayType);
                hosts.PushBack(rapidjson::Value(proxy.Host.c_str(), allocator), allocator);
                transport.AddMember("host", hosts, allocator);
            }
            transport.AddMember("path", rapidjson::Value(proxy.Path.empty() ? "/" : proxy.Path.c_str(), allocator), allocator);
            transport.AddMember("method", "GET", allocator);
            addHeaders(transport, proxy, allocator);
            break;
        }
        case "ws"_hash:
        {
            if (http_upgrade)
            {
                transport.AddMember("type", "httpupgrade", allocator);
                if (!proxy.Host.empty())
                    transport.AddMember("host", rapidjson::Value(proxy.Host.c_str(), allocator), allocator);
            }
            else
            {
                transport.AddMember("type", "ws", allocator);
                if (proxy.WsMaxEarlyData > 0)
                {
                    transport.AddMember("max_early_data", proxy.WsMaxEarlyData, allocator);
                    if (!proxy.WsEarlyDataHeaderName.empty())
                        transport.AddMember("early_data_header_name", rapidjson::Value(proxy.WsEarlyDataHeaderName.c_str(), allocator), allocator);
                }
            }
            transport.AddMember("path", rapidjson::Value(proxy.Path.empty() ? "/" : proxy.Path.c_str(), allocator), allocator);
            addHeaders(transport, proxy, allocator);
            break;
        }
        case "httpupgrade"_hash:
        {
            transport.AddMember("type", "httpupgrade", allocator);
            if (!proxy.Host.empty())
                transport.AddMember("host", rapidjson::Value(proxy.Host.c_str(), allocator), allocator);
            transport.AddMember("path", rapidjson::Value(proxy.Path.empty() ? "/" : proxy.Path.c_str(), allocator), allocator);
            addHeaders(transport, proxy, allocator);
            break;
        }
        case "quic"_hash:
        {
            transport.AddMember("type", "quic", allocator);
            break;
        }
        case "grpc"_hash:
        {
            transport.AddMember("type", "grpc", allocator);
            const std::string &service_name = !proxy.GrpcServiceName.empty() ? proxy.GrpcServiceName : proxy.Path;
            if (!service_name.empty())
                transport.AddMember("service_name", rapidjson::StringRef(service_name.c_str()), allocator);
            break;
        }
        default:
            break;
    }
    return transport;
}

static void addSingBoxCommonMembers(rapidjson::Value &proxy, const Proxy &x, const rapidjson::GenericStringRef<rapidjson::Value::Ch> &type, rapidjson::MemoryPoolAllocator<> &allocator)
{
    proxy.AddMember("type", type, allocator);
    proxy.AddMember("tag", rapidjson::StringRef(x.Remark.c_str()), allocator);
    proxy.AddMember("server", rapidjson::StringRef(x.Hostname.c_str()), allocator);
    proxy.AddMember("server_port", x.Port, allocator);
}

static void addSingBoxMultiplex(rapidjson::Value &proxy, const Proxy &x, rapidjson::MemoryPoolAllocator<> &allocator)
{
    if (x.SmuxEnabled.is_undef() || !x.SmuxEnabled.get())
        return;

    rapidjson::Value multiplex(rapidjson::kObjectType);
    multiplex.AddMember("enabled", true, allocator);
    if (!x.SmuxProtocol.empty())
    {
        const std::string protocol = toLower(trim(x.SmuxProtocol));
        if (protocol == "smux" || protocol == "yamux" || protocol == "h2mux")
            multiplex.AddMember("protocol", rapidjson::Value(protocol.c_str(), allocator), allocator);
    }
    if (x.SmuxMaxStreams > 0)
        multiplex.AddMember("max_streams", x.SmuxMaxStreams, allocator);
    else
    {
        if (x.SmuxMaxConnections > 0)
            multiplex.AddMember("max_connections", x.SmuxMaxConnections, allocator);
        if (x.SmuxMinStreams > 0)
            multiplex.AddMember("min_streams", x.SmuxMinStreams, allocator);
    }
    if (!x.SmuxPadding.is_undef() && x.SmuxPadding.get())
        multiplex.AddMember("padding", true, allocator);
    proxy.AddMember("multiplex", multiplex, allocator);
}

static rapidjson::Value vectorToJsonArray(const std::vector<std::string> &array, rapidjson::MemoryPoolAllocator<> &allocator)
{
    rapidjson::Value result(rapidjson::kArrayType);
    for(const auto &x : array)
        result.PushBack(rapidjson::Value(trim(x).c_str(), allocator), allocator);
    return result;
}

static rapidjson::Value stringArrayToJsonArray(const std::string &array, const std::string &delimiter, rapidjson::MemoryPoolAllocator<> &allocator)
{
    rapidjson::Value result(rapidjson::kArrayType);
    string_array vArray = split(array, delimiter);
    for (const auto &x : vArray)
        result.PushBack(rapidjson::Value(trim(x).c_str(), allocator), allocator);
    return result;
}

static rapidjson::Value buildSingBoxHysteria2ServerPorts(const std::string &ports, rapidjson::MemoryPoolAllocator<> &allocator)
{
    rapidjson::Value result(rapidjson::kArrayType);
    string_array port_list = split(ports, ",");
    for (const auto &raw_port : port_list)
    {
        std::string port_entry = trim(raw_port);
        if (port_entry.empty())
            continue;

        const bool is_single_port = std::all_of(port_entry.begin(), port_entry.end(), [](unsigned char ch) { return std::isdigit(ch); });
        if (is_single_port)
            port_entry = port_entry + ":" + port_entry;
        else
        {
            // sing-box server_ports entries are "start:end"; internal ranges may be dash-separated (mport/mihomo)
            const size_t dash_pos = port_entry.find('-');
            if(dash_pos != std::string::npos)
                port_entry = port_entry.substr(0, dash_pos) + ":" + port_entry.substr(dash_pos + 1);
        }

        result.PushBack(rapidjson::Value(port_entry.c_str(), allocator), allocator);
    }
    return result;
}

// mihomo keeps ECHConfigList as base64, while sing-box expects a PEM block of
// the same bytes.  Normalize through a decode/encode round trip so URL-safe or
// unpadded input still produces a valid PEM body.
static std::string echConfigToSingBoxPEM(const std::string &config)
{
    if(config.empty())
        return "";
    if(startsWith(config, "-----BEGIN"))
        return config;
    std::string raw = base64Decode(config, true);
    if(raw.empty())
        return "";
    std::string encoded = base64Encode(raw), result = "-----BEGIN ECH CONFIGS-----\n";
    for(string_size i = 0; i < encoded.size(); i += 64)
        result += encoded.substr(i, 64) + "\n";
    result += "-----END ECH CONFIGS-----";
    return result;
}

// mihomo: "Header: value\r\nHeader2: value2"; sing-box: { "Header": "value" }.
static rapidjson::Value naiveHeadersToSingBox(const std::string &headers, rapidjson::MemoryPoolAllocator<> &allocator)
{
    rapidjson::Value result(rapidjson::kObjectType);
    for(const std::string &line : split(replaceAllDistinct(headers, "\r\n", "\n"), "\n"))
    {
        std::string item = trim(line);
        string_size pos = item.find(':');
        if(pos == std::string::npos)
            continue;
        std::string key = trim(item.substr(0, pos)), value = trim(item.substr(pos + 1));
        if(key.empty())
            continue;
        result.AddMember(rapidjson::Value(key.c_str(), allocator), rapidjson::Value(value.c_str(), allocator), allocator);
    }
    return result;
}

void proxyToSingBox(std::vector<Proxy> &nodes, rapidjson::Document &json, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext) {
    using namespace rapidjson_ext;
    rapidjson::Document::AllocatorType &allocator = json.GetAllocator();
    rapidjson::Value outbounds(rapidjson::kArrayType), endpoints(rapidjson::kArrayType), route(rapidjson::kArrayType);
    std::vector<Proxy> nodelist;
    string_array remarks_list;
    std::vector<std::string> Alpn;

    if (!ext.nodelist)
    {
        auto direct = buildObject(allocator, "type", "direct", "tag", "DIRECT");
        outbounds.PushBack(direct, allocator);
        auto reject = buildObject(allocator, "type", "block", "tag", "REJECT");
        outbounds.PushBack(reject, allocator);
    }

    for (Proxy &x : nodes)
    {
        std::string type = getProxyTypeName(x.Type);
        if (ext.append_proxy_type)
            x.Remark = "[" + type + "] " + x.Remark;

        processRemark(x.Remark, remarks_list, false);

        tribool udp = ext.udp, tfo = ext.tfo, scv = ext.skip_cert_verify, xudp = ext.xudp;
        udp.define(x.UDP);
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);
        xudp.define(x.XUDP);
        rapidjson::Value proxy(rapidjson::kObjectType);
        bool is_endpoint = false;
        switch (x.Type)
        {
            case ProxyType::Shadowsocks:
            {
                addSingBoxCommonMembers(proxy, x, "shadowsocks", allocator);
                proxy.AddMember("method", rapidjson::StringRef(x.EncryptMethod.c_str()), allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                if(!x.Plugin.empty() && !x.PluginOption.empty())
                {
                    std::string pluginName = x.Plugin;
                    if(pluginName == "simple-obfs" || pluginName == "obfs")
                        pluginName = "obfs-local";
                    else if(pluginName == "xray-plugin")
                        pluginName = "v2ray-plugin";
                    static const std::unordered_set<std::string> allowedPlugins = {"obfs-local", "v2ray-plugin"};
                    if(allowedPlugins.count(pluginName))
                    {
                        proxy.AddMember("plugin", rapidjson::Value(pluginName.c_str(), allocator), allocator);
                        proxy.AddMember("plugin_opts", rapidjson::StringRef(x.PluginOption.c_str()), allocator);
                    }
                    else
                        writeLog(0, "Shadowsocks plugin '" + x.Plugin + "' is not supported by sing-box, ignored: " + x.Remark, LOG_LEVEL_WARNING);
                }
                addSingBoxMultiplex(proxy, x, allocator);
                break;
            }
            case ProxyType::ShadowsocksR:
            {
                writeLog(0, "ShadowsocksR is not supported by sing-box since 1.6.0, skipped: " + x.Remark, LOG_LEVEL_WARNING);
                continue;
            }
            case ProxyType::VMess:
            {
                addSingBoxCommonMembers(proxy, x, "vmess", allocator);
                proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()), allocator);
                proxy.AddMember("alter_id", x.AlterId, allocator);
                proxy.AddMember("security", rapidjson::StringRef(x.EncryptMethod.c_str()), allocator);
                if(!x.GlobalPadding.is_undef())
                    proxy.AddMember("global_padding", x.GlobalPadding.get(), allocator);
                if(!x.AuthenticatedLength.is_undef())
                    proxy.AddMember("authenticated_length", x.AuthenticatedLength.get(), allocator);
                if(!x.PacketEncoding.empty())
                    proxy.AddMember("packet_encoding", rapidjson::StringRef(x.PacketEncoding.c_str()), allocator);
                else if(xudp && udp)
                    proxy.AddMember("packet_encoding", "xudp", allocator);

                auto transport = buildSingBoxTransport(x, allocator);
                if (!transport.ObjectEmpty())
                    proxy.AddMember("transport", transport, allocator);
                addSingBoxMultiplex(proxy, x, allocator);
                break;
            }
            case ProxyType::Trojan:
            {
                addSingBoxCommonMembers(proxy, x, "trojan", allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);

                auto transport = buildSingBoxTransport(x, allocator);
                if (!transport.ObjectEmpty())
                    proxy.AddMember("transport", transport, allocator);
                addSingBoxMultiplex(proxy, x, allocator);
                break;
            }
            case ProxyType::WireGuard:
            {
                is_endpoint = true;
                proxy.AddMember("type", "wireguard", allocator);
                proxy.AddMember("tag", rapidjson::StringRef(x.Remark.c_str()), allocator);
                rapidjson::Value addresses(rapidjson::kArrayType);
                auto add_address = [&](const std::string &address) {
                    std::string value = trim(address);
                    if (value.empty())
                        return;
                    if (value.find('/') == std::string::npos)
                        value += value.find(':') == std::string::npos ? "/32" : "/128";
                    addresses.PushBack(rapidjson::Value(value.c_str(), allocator), allocator);
                };
                add_address(x.SelfIP);
                add_address(x.SelfIPv6);
                proxy.AddMember("address", addresses, allocator);
                proxy.AddMember("private_key", rapidjson::StringRef(x.PrivateKey.c_str()), allocator);
                if (x.Mtu > 0)
                    proxy.AddMember("mtu", x.Mtu, allocator);

                rapidjson::Value peer(rapidjson::kObjectType);
                peer.AddMember("address", rapidjson::StringRef(x.Hostname.c_str()), allocator);
                peer.AddMember("port", x.Port, allocator);
                peer.AddMember("public_key", rapidjson::StringRef(x.PublicKey.c_str()), allocator);
                if (!x.PreSharedKey.empty())
                    peer.AddMember("pre_shared_key", rapidjson::StringRef(x.PreSharedKey.c_str()), allocator);

                if (!x.AllowedIPs.empty())
                    peer.AddMember("allowed_ips", stringArrayToJsonArray(x.AllowedIPs, ",", allocator), allocator);
                else
                {
                    rapidjson::Value allowed_ips(rapidjson::kArrayType);
                    allowed_ips.PushBack("0.0.0.0/0", allocator);
                    allowed_ips.PushBack("::/0", allocator);
                    peer.AddMember("allowed_ips", allowed_ips, allocator);
                }

                string_array reserved_values = x.Reserved;
                if (reserved_values.empty() && !x.ClientId.empty())
                    reserved_values = split(x.ClientId, ",");
                if (!reserved_values.empty())
                {
                    rapidjson::Value reserved(rapidjson::kArrayType);
                    for (const auto &item : reserved_values)
                    {
                        const int value = to_int(trim(item), -1);
                        if (value < 0 || value > 255)
                            continue;
                        rapidjson::Value number(value);
                        reserved.PushBack(number, allocator);
                    }
                    if (reserved.Size() > 0)
                        peer.AddMember("reserved", reserved, allocator);
                }

                if (x.KeepAlive > 0)
                    peer.AddMember("persistent_keepalive_interval", x.KeepAlive, allocator);

                rapidjson::Value peers(rapidjson::kArrayType);
                peers.PushBack(peer, allocator);
                proxy.AddMember("peers", peers, allocator);
                break;
            }
            case ProxyType::Hysteria:
            {
                addSingBoxCommonMembers(proxy, x, "hysteria", allocator);
                if (!x.Ports.empty())
                {
                    proxy.RemoveMember("server_port");
                    proxy.AddMember("server_ports", buildSingBoxHysteria2ServerPorts(x.Ports, allocator), allocator);
                }
                if (x.HopInterval)
                    proxy.AddMember("hop_interval", rapidjson::Value(formatSingBoxInterval(x.HopInterval).c_str(), allocator), allocator);
                if (!x.Up.empty())
                    proxy.AddMember("up_mbps", x.UpSpeed, allocator);
                if (!x.Down.empty())
                    proxy.AddMember("down_mbps", x.DownSpeed, allocator);
                if (!x.OBFS.empty())
                {
                    proxy.AddMember("obfs", rapidjson::StringRef(x.OBFS.c_str()), allocator);
                }
                if (!x.AuthStr.empty())
                {
                    proxy.AddMember("auth_str", rapidjson::StringRef(x.AuthStr.c_str()), allocator);
                    rapidjson::Value auth_str;
                    auth_str.SetString(base64Encode(x.AuthStr).c_str(), allocator);
                    proxy.AddMember("auth", auth_str, allocator);
                }
                if (x.RecvWindowConn)
                    proxy.AddMember("stream_receive_window", x.RecvWindowConn, allocator);
                if (x.RecvWindow)
                    proxy.AddMember("connection_receive_window", x.RecvWindow, allocator);
                if (!x.DisableMtuDiscovery.is_undef())
                    proxy.AddMember("disable_path_mtu_discovery", x.DisableMtuDiscovery.get(), allocator);
                break;
            }
            case ProxyType::Hysteria2:
            {
                addSingBoxCommonMembers(proxy, x, "hysteria2", allocator);
                if (!x.Ports.empty())
                {
                    proxy.RemoveMember("server_port");
                    proxy.AddMember("server_ports", buildSingBoxHysteria2ServerPorts(x.Ports, allocator), allocator);
                }
                if (!x.Up.empty())
                    proxy.AddMember("up_mbps", x.UpSpeed, allocator);
                if (!x.Down.empty())
                    proxy.AddMember("down_mbps", x.DownSpeed, allocator);
                if (!x.OBFS.empty())
                {
                    rapidjson::Value obfs(rapidjson::kObjectType);
                    obfs.AddMember("type", rapidjson::StringRef(x.OBFS.c_str()), allocator);
                    if (!x.OBFSParam.empty())
                        obfs.AddMember("password", rapidjson::StringRef(x.OBFSParam.c_str()), allocator);
                    if (x.ObfsMinPacketSize > 0)
                        obfs.AddMember("min_packet_size", x.ObfsMinPacketSize, allocator);
                    if (x.ObfsMaxPacketSize > 0)
                        obfs.AddMember("max_packet_size", x.ObfsMaxPacketSize, allocator);
                    proxy.AddMember("obfs", obfs, allocator);
                }
                if (!x.Password.empty())
                    proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                if (x.HopInterval)
                    proxy.AddMember("hop_interval", rapidjson::Value(formatSingBoxInterval(x.HopInterval).c_str(), allocator), allocator);
                break;
            }
            case ProxyType::TUIC:
            {
                addSingBoxCommonMembers(proxy, x, "tuic", allocator);
                if(!x.UUID.empty())
                    proxy.AddMember("uuid", rapidjson::StringRef(x.UUID.c_str()), allocator);
                if(!x.Password.empty())
                    proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                if(!x.HeartbeatInterval.empty())
                    proxy.AddMember("heartbeat", rapidjson::StringRef(x.HeartbeatInterval.c_str()), allocator);
                if(!x.CongestionController.empty())
                    proxy.AddMember("congestion_control", rapidjson::StringRef(x.CongestionController.c_str()), allocator);
                if(!x.UdpRelayMode.empty())
                    proxy.AddMember("udp_relay_mode", rapidjson::StringRef(x.UdpRelayMode.c_str()), allocator);
                if(!x.ReduceRTT.is_undef())
                    proxy.AddMember("zero_rtt_handshake", x.ReduceRTT.get(), allocator);
                break;
            }
            case ProxyType::VLESS:
            {
                addSingBoxCommonMembers(proxy, x, "vless", allocator);
                if(!x.UUID.empty())
                    proxy.AddMember("uuid", rapidjson::StringRef(x.UUID.c_str()), allocator);
                if(!x.PacketEncoding.empty())
                    proxy.AddMember("packet_encoding", rapidjson::StringRef(x.PacketEncoding.c_str()), allocator);
                else if(xudp && udp)
                    proxy.AddMember("packet_encoding", "xudp", allocator);
                if(!x.Flow.empty())
                    proxy.AddMember("flow", rapidjson::StringRef(x.Flow.c_str()), allocator);

                auto vlesstransport = buildSingBoxTransport(x, allocator);
                if (!vlesstransport.ObjectEmpty())
                    proxy.AddMember("transport", vlesstransport, allocator);
                addSingBoxMultiplex(proxy, x, allocator);
                if(x.TLSSecure && !proxy.HasMember("tls"))
                {
                    rapidjson::Value tls(rapidjson::kObjectType);
                    tls.AddMember("enabled", true, allocator);
                    if(!x.ServerName.empty())
                        tls.AddMember("server_name", rapidjson::StringRef(x.ServerName.c_str()), allocator);
                    else if(!x.SNI.empty())
                        tls.AddMember("server_name", rapidjson::StringRef(x.SNI.c_str()), allocator);
                    else if(!x.Host.empty())
                        tls.AddMember("server_name", rapidjson::StringRef(x.Host.c_str()), allocator);
                    if(!scv.is_undef())
                        tls.AddMember("insecure", scv.get(), allocator);
                    if(!x.AlpnList.empty())
                    {
                        auto alpns = vectorToJsonArray(x.AlpnList, allocator);
                        if(!alpns.Empty())
                            tls.AddMember("alpn", alpns, allocator);
                    }
                    else if(!x.Alpn.empty())
                    {
                        auto alpns = stringArrayToJsonArray(x.Alpn, ",", allocator);
                        if(!alpns.Empty())
                            tls.AddMember("alpn", alpns, allocator);
                    }
                    const std::string &utls_fp = !x.ClientFingerprint.empty() ? x.ClientFingerprint : x.Fingerprint;
                    if(!x.PublicKey.empty())
                    {
                        rapidjson::Value reality(rapidjson::kObjectType);
                        reality.AddMember("enabled", true, allocator);
                        reality.AddMember("public_key", rapidjson::StringRef(x.PublicKey.c_str()), allocator);
                        if(!x.ShortID.empty())
                            reality.AddMember("short_id", rapidjson::StringRef(x.ShortID.c_str()), allocator);
                        tls.AddMember("reality", reality, allocator);
                        rapidjson::Value utls(rapidjson::kObjectType);
                        utls.AddMember("enabled", true, allocator);
                        if(!utls_fp.empty())
                            utls.AddMember("fingerprint", rapidjson::StringRef(utls_fp.c_str()), allocator);
                        else
                            utls.AddMember("fingerprint", "chrome", allocator);
                        tls.AddMember("utls", utls, allocator);
                    }
                    else if(!utls_fp.empty())
                    {
                        rapidjson::Value utls(rapidjson::kObjectType);
                        utls.AddMember("enabled", true, allocator);
                        utls.AddMember("fingerprint", rapidjson::StringRef(utls_fp.c_str()), allocator);
                        tls.AddMember("utls", utls, allocator);
                    }
                    proxy.AddMember("tls", tls, allocator);
                }
                break;
            }
            case ProxyType::HTTP:
            case ProxyType::HTTPS:
            {
                addSingBoxCommonMembers(proxy, x, "http", allocator);
                proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()), allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                break;
            }
            case ProxyType::SOCKS5:
            {
                addSingBoxCommonMembers(proxy, x, "socks", allocator);
                proxy.AddMember("version", "5", allocator);
                proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()), allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                break;
            }
            case ProxyType::AnyTLS:
            {
                addSingBoxCommonMembers(proxy, x, "anytls", allocator);
                if(!x.Password.empty())
                    proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                break;
            }
            case ProxyType::Naive:
            {
                addSingBoxCommonMembers(proxy, x, "naive", allocator);
                if(!x.Username.empty())
                    proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()), allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                if(x.NaiveProtocol == "quic")
                    proxy.AddMember("quic", true, allocator);
                if(x.NaiveInsecureConcurrency > 0)
                    proxy.AddMember("insecure_concurrency", x.NaiveInsecureConcurrency, allocator);
                if(!x.NaiveExtraHeaders.empty())
                {
                    rapidjson::Value headers = naiveHeadersToSingBox(x.NaiveExtraHeaders, allocator);
                    if(headers.MemberCount() > 0)
                        proxy.AddMember("extra_headers", headers, allocator);
                }
                if(!x.UDPoverTCP.is_undef())
                {
                    if(x.UDPoverTCP.get())
                    {
                        rapidjson::Value udp_over_tcp(rapidjson::kObjectType);
                        udp_over_tcp.AddMember("enabled", true, allocator);
                        if(x.UDPOverTCPVersion > 0)
                            udp_over_tcp.AddMember("version", x.UDPOverTCPVersion, allocator);
                        proxy.AddMember("udp_over_tcp", udp_over_tcp, allocator);
                    }
                    else
                        proxy.AddMember("udp_over_tcp", false, allocator);
                }
                // naive requires TLS and only accepts server_name/certificate/certificate_path/ech,
                // so the generic TLS block below must not run for it
                rapidjson::Value tls(rapidjson::kObjectType);
                tls.AddMember("enabled", true, allocator);
                if(!x.SNI.empty())
                    tls.AddMember("server_name", rapidjson::StringRef(x.SNI.c_str()), allocator);
                if(!x.Ca.empty())
                    tls.AddMember("certificate", rapidjson::StringRef(x.Ca.c_str()), allocator);
                else if(!x.CaStr.empty())
                    tls.AddMember("certificate", rapidjson::StringRef(x.CaStr.c_str()), allocator);
                if(!x.EchEnable.is_undef() || !x.EchConfig.empty() || !x.EchQueryServerName.empty())
                {
                    rapidjson::Value ech(rapidjson::kObjectType);
                    ech.AddMember("enabled", !x.EchEnable.is_undef() ? x.EchEnable.get() : true, allocator);
                    if(!x.EchConfig.empty())
                    {
                        std::string config = echConfigToSingBoxPEM(x.EchConfig);
                        if(!config.empty())
                            ech.AddMember("config", rapidjson::Value(config.c_str(), allocator), allocator);
                    }
                    if(!x.EchQueryServerName.empty())
                        ech.AddMember("query_server_name", rapidjson::StringRef(x.EchQueryServerName.c_str()), allocator);
                    tls.AddMember("ech", ech, allocator);
                }
                proxy.AddMember("tls", tls, allocator);
                break;
            }
            default:
                continue;
        }
        if (!is_endpoint && x.TLSSecure && !proxy.HasMember("tls"))
        {
            rapidjson::Value tls(rapidjson::kObjectType);
            tls.AddMember("enabled", true, allocator);
            if (!x.ServerName.empty())
                tls.AddMember("server_name", rapidjson::StringRef(x.ServerName.c_str()), allocator);
            else if (!x.SNI.empty())
                tls.AddMember("server_name", rapidjson::StringRef(x.SNI.c_str()), allocator);
            else if (!x.Host.empty())
                tls.AddMember("server_name", rapidjson::StringRef(x.Host.c_str()), allocator);
            tls.AddMember("insecure", buildBooleanValue(scv), allocator);
            if (!x.AlpnList.empty())
            {
                auto alpns = vectorToJsonArray(x.AlpnList, allocator);
                tls.AddMember("alpn", alpns, allocator);
            }
            else if(!x.Alpn.empty())
            {
                rapidjson::Value alpn = stringArrayToJsonArray(x.Alpn, ",", allocator);
                tls.AddMember("alpn", alpn, allocator);
            }
            const std::string &utls_fp = !x.ClientFingerprint.empty() ? x.ClientFingerprint : x.Fingerprint;
            if (!utls_fp.empty())
            {
                rapidjson::Value utls(rapidjson::kObjectType);
                utls.AddMember("enabled", true, allocator);
                utls.AddMember("fingerprint", rapidjson::StringRef(utls_fp.c_str()), allocator);
                tls.AddMember("utls", utls, allocator);
            }
            if (!x.Ca.empty())
            {
                rapidjson::Value ca_str(rapidjson::kStringType);
                ca_str.SetString(x.Ca.c_str(), allocator);
                tls.AddMember("certificate", ca_str, allocator);
            }
            if (!x.CaStr.empty())
                tls.AddMember("certificate", rapidjson::StringRef(x.CaStr.c_str()), allocator);
            proxy.AddMember("tls", tls, allocator);
        }
        if (!x.UnderlyingProxy.empty()) {
            proxy.AddMember("detour", rapidjson::Value(x.UnderlyingProxy.c_str(), allocator), allocator);
        }
        if (!udp.is_undef() && !udp)
        {
            if (!is_endpoint && x.Type != ProxyType::HTTP && x.Type != ProxyType::HTTPS && x.Type != ProxyType::AnyTLS)
                proxy.AddMember("network", "tcp", allocator);
        }
        if (!tfo.is_undef())
        {
            proxy.AddMember("tcp_fast_open", buildBooleanValue(tfo), allocator);
        }
        nodelist.push_back(x);
        remarks_list.emplace_back(x.Remark);
        if (is_endpoint)
            endpoints.PushBack(proxy, allocator);
        else
            outbounds.PushBack(proxy, allocator);
    }

    if (ext.nodelist)
    {
        json | AddMemberOrReplace("outbounds", outbounds, allocator);
        if (!endpoints.Empty())
            json | AddMemberOrReplace("endpoints", endpoints, allocator);
        return;
    }

    for (const ProxyGroupConfig &x: extra_proxy_group)
    {
        string_array filtered_nodelist;
        std::string type;
        switch (x.Type)
        {
            case ProxyGroupType::Select:
            {
                type = "selector";
                break;
            }
            case ProxyGroupType::URLTest:
            case ProxyGroupType::Fallback:
            case ProxyGroupType::LoadBalance:
            {
                type = "urltest";
                break;
            }
            default:
                continue;
        }
        for (const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if (filtered_nodelist.empty())
            filtered_nodelist.emplace_back("DIRECT");

        rapidjson::Value group(rapidjson::kObjectType);

        group.AddMember("type", rapidjson::Value(type.c_str(), allocator), allocator);
        group.AddMember("tag", rapidjson::Value(x.Name.c_str(), allocator), allocator);

        rapidjson::Value group_outbounds(rapidjson::kArrayType);
        for (const std::string& y: filtered_nodelist)
        {
            group_outbounds.PushBack(rapidjson::Value(y.c_str(), allocator), allocator);
        }
        group.AddMember("outbounds", group_outbounds, allocator);

        if (x.Type == ProxyGroupType::URLTest)
        {
            group.AddMember("url", rapidjson::Value(x.Url.c_str(), allocator), allocator);
            group.AddMember("interval", rapidjson::Value(formatSingBoxInterval(x.Interval).c_str(), allocator), allocator);
            if (x.Tolerance > 0)
                group.AddMember("tolerance", x.Tolerance, allocator);
        }
        outbounds.PushBack(group, allocator);
    }

    if (global.singBoxAddClashModes)
    {
        auto global_group = rapidjson::Value(rapidjson::kObjectType);
        global_group.AddMember("type", "selector", allocator);
        global_group.AddMember("tag", "GLOBAL", allocator);
        global_group.AddMember("outbounds", rapidjson::Value(rapidjson::kArrayType), allocator);
        global_group["outbounds"].PushBack("DIRECT", allocator);
        for (auto &x: remarks_list)
        {
            global_group["outbounds"].PushBack(rapidjson::Value(x.c_str(), allocator), allocator);
        }
        outbounds.PushBack(global_group, allocator);
    }

    json | AddMemberOrReplace("outbounds", outbounds, allocator);
    json | AddMemberOrReplace("endpoints", endpoints, allocator);
}

std::string proxyToSingBox(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    using namespace rapidjson_ext;
    rapidjson::Document json;

    if (!ext.nodelist)
    {
        json.Parse(base_conf.data());
        if (json.HasParseError())
        {
            writeLog(0, "sing-box base loader failed with error: " +
                        std::string(rapidjson::GetParseError_En(json.GetParseError())), LOG_LEVEL_ERROR);
            return "";
        }
    }
    else
    {
        json.SetObject();
    }

    proxyToSingBox(nodes, json, ruleset_content_array, extra_proxy_group, ext);

    if(ext.nodelist || !ext.enable_rule_generator)
        return json | SerializeObject();

    rulesetToSingBox(json, ruleset_content_array, ext.overwrite_original_rules);

    return json | SerializeObject();
}
