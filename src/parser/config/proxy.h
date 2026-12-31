#ifndef PROXY_H_INCLUDED
#define PROXY_H_INCLUDED

#include <string>
#include <vector>
#include <map>

#include "utils/tribool.h"

using String = std::string;
using StringArray = std::vector<String>;
using StringMap = std::map<String, String>;

enum class ProxyType
{
    Unknown,
    Shadowsocks,
    ShadowsocksR,
    VMess,
    VLESS,
    Trojan,
    Snell,
    HTTP,
    HTTPS,
    SOCKS5,
    WireGuard,
    Hysteria,
    Hysteria2,
    Masque,
    TUIC,
    GostRelay,
    AnyTLS,
    OpenVPN,
    SSH,
    Mieru,
    Sudoku,
    TrustTunnel,
    Tailscale,
    ZeroTier,
    ShadowQuic,
    EasyTier,
    H2Connect,
    Naive,
    Tsubasa
};

inline String getProxyTypeName(ProxyType type)
{
    switch(type)
    {
    case ProxyType::Shadowsocks:
        return "SS";
    case ProxyType::ShadowsocksR:
        return "SSR";
    case ProxyType::VMess:
        return "VMess";
    case ProxyType::VLESS:
        return "VLESS";
    case ProxyType::Trojan:
        return "Trojan";
    case ProxyType::Snell:
        return "Snell";
    case ProxyType::HTTP:
        return "HTTP";
    case ProxyType::HTTPS:
        return "HTTPS";
    case ProxyType::SOCKS5:
        return "SOCKS5";
    case ProxyType::WireGuard:
        return "WireGuard";
    case ProxyType::Hysteria:
        return "Hysteria";
    case ProxyType::Hysteria2:
        return "Hysteria2";
    case ProxyType::Masque:
        return "Masque";
    case ProxyType::TUIC:
        return "TUIC";
    case ProxyType::GostRelay:
        return "GostRelay";
    case ProxyType::AnyTLS:
        return "AnyTLS";
    case ProxyType::OpenVPN:
        return "OpenVPN";
    case ProxyType::SSH:
        return "SSH";
    case ProxyType::Mieru:
        return "Mieru";
    case ProxyType::Sudoku:
        return "SUDOKU";
    case ProxyType::TrustTunnel:
        return "TrustTunnel";
    case ProxyType::Tailscale:
        return "Tailscale";
    case ProxyType::ZeroTier:
        return "ZeroTier";
    case ProxyType::ShadowQuic:
        return "ShadowQuic";
    case ProxyType::EasyTier:
        return "EasyTier";
    case ProxyType::H2Connect:
        return "H2Connect";
    case ProxyType::Naive:
        return "Naive";
    case ProxyType::Tsubasa:
        return "Tsubasa";
    default:
        return "Unknown";
    }
}

struct Proxy
{
    // common
    ProxyType Type = ProxyType::Unknown;
    uint32_t Id = 0;
    uint32_t GroupId = 0;
    String Group;
    String Remark;
    String Hostname;
    uint16_t Port = 0;
    uint16_t UDPPort = 0;
    String Username;
    String Password;
    String EncryptMethod;
    String UnderlyingProxy;
    String IPVersion;
    tribool UDP;
    tribool XUDP;
    tribool TCPFastOpen;
    tribool UDPoverTCP;
    tribool TLS13;
    tribool AllowInsecure;
    tribool MPTCP;
    tribool UDPOverStream;
    int UDPOverStreamVersion = 0;
    int UDPOverTCPVersion = 0;
    int RoutingMark = 0;
    String InterfaceName;
    String ServerName;
    String SNI;
    String NameCertVerify;
    tribool AlwaysUseConnect;
    String CustomHeaders;
    int MaxStreams = 0;
    String Fingerprint;
    String TLSPubkeySha256;
    String ClientFingerprint;
    String Certificate;
    String CertificateKey;
    String TLSStr;
    bool TLSSecure = false;
    String EchConfig;
    String EchQueryServerName;
    tribool EchEnable;

    // SS-specific
    String Plugin;
    String PluginOption;
    tribool SmuxEnabled;
    String SmuxProtocol;
    int SmuxMaxConnections = 0;
    int SmuxMaxStreams = 0;
    int SmuxMinStreams = 0;
    tribool SmuxPadding;
    tribool SmuxStatistic;
    tribool SmuxOnlyTcp;
    String KCPKey;
    String KCPCrypt;
    String KCPMode;
    uint16_t KCPConn = 1;
    uint16_t KCPAutoExpire = 0;
    uint16_t KCPScavengeTTL = 600;
    uint16_t KCPMtu = 1350;
    uint32_t KCPRateLimit = 0;
    uint16_t KCPSndWnd = 128;
    uint16_t KCPRcvWnd = 512;
    uint16_t KCPDataShard = 10;
    uint16_t KCPParityShard = 3;
    uint8_t KCPDSCP = 0;
    bool KCPNoComp = false;
    bool KCPAckNoDelay = false;
    uint16_t KCPNodelay = 0;
    uint16_t KCPInterval = 50;
    uint16_t KCPResend = 0;
    uint32_t KCPSockbuf = 4194304;
    uint16_t KCPSmuxver = 1;
    uint32_t KCPSmuxbuf = 4194304;
    uint16_t KCPFramesize = 8192;
    uint32_t KCPStreambuf = 2097152;
    uint16_t KCPKeepalive = 10;

    // SSR-specific
    String Protocol;
    String ProtocolParam;
    String OBFS;
    String OBFSParam;
    String OBFSPassword;
    String GeckoPassword;

    // VMess/VLESS-specific: common
    String UserId;
    uint16_t AlterId = 0;
    String FakeType;
    String UUID;
    String Token;
    String TransferProtocol;
    String Host;
    String Path;
    String Edge;
    String Alpn;
    std::vector<String> AlpnList;
    String Flow;
    uint32_t XTLS = 0;
    String PacketEncoding;
    String ShortID;
    String SpiderX;
    tribool FlowShow;
    tribool PacketAddr;
    tribool GlobalPadding;
    tribool AuthenticatedLength;
    String Encryption;
    tribool SupportX25519Mlkem768;
    tribool V2rayHttpUpgrade;
    tribool V2rayHttpUpgradeFastOpen;

    // VMess/VLESS-specific: network=ws (ws-opts)
    String WsPath;
    String WsHeaders;
    String WsHeadersMap;
    std::string WsEarlyDataHeaderName;
    int WsMaxEarlyData = 0;

    // VMess/VLESS-specific: network=http (http-opts)
    String HTTPHeaders;
    String HTTPOptsMethod;
    StringArray HTTPOptsPaths;
    String HTTPOptsHeaders;

    // VMess/VLESS-specific: network=h2 (h2-opts)
    StringArray H2Hosts;

    // VMess/VLESS-specific: network=grpc (grpc-opts)
    String GrpcServiceName;
    String GRPCMode;
    String GrpcUserAgent;
    uint32_t GrpcPingInterval = 0;
    uint32_t GrpcMaxConnections = 0;
    uint32_t GrpcMinStreams = 0;
    uint32_t GrpcMaxStreams = 0;

    // VMess/VLESS-specific: network=quic (quic-opts)
    String QUICSecure;
    String QUICSecret;

    // VMess/VLESS-specific: network=xhttp (xhttp-opts)
    tribool XHTTPNoGRPCHeader;
    String XHTTPXPaddingBytes;
    tribool XHTTPXPaddingObfsMode;
    String XHTTPXPaddingKey;
    String XHTTPXPaddingHeader;
    String XHTTPXPaddingPlacement;
    String XHTTPXPaddingMethod;
    String XHTTPUplinkHTTPMethod;
    String XHTTPSessionPlacement;
    String XHTTPSessionKey;
    String XHTTPSessionTable;
    String XHTTPSessionLength;
    String XHTTPSeqPlacement;
    String XHTTPSeqKey;
    String XHTTPUplinkDataPlacement;
    String XHTTPUplinkDataKey;
    String XHTTPUplinkChunkSize;
    String XHTTPScMaxEachPostBytes;
    String XHTTPScMaxBufferedPosts;
    String XHTTPScMinPostsIntervalMs;
    uint32_t XHTTPMaxReceiveBufferPerStream = 0; // bytes; 0 keeps the HTTP/2 library default (omitted)
    String XHTTPHeaders;
    String XHTTPReuseMaxConnections;
    String XHTTPReuseMaxConcurrency;
    String XHTTPReuseCMaxReuseTimes;
    String XHTTPReuseHMaxRequestTimes;
    String XHTTPReuseHMaxReusableSecs;
    uint32_t XHTTPReuseHKeepAlivePeriod = 0;

    // VMess/VLESS-specific: xhttp download-settings
    String XHTTPDownloadPath;
    String XHTTPDownloadHost;
    String XHTTPDownloadHeaders;
    String XHTTPDownloadReuseMaxConnections;
    String XHTTPDownloadReuseMaxConcurrency;
    String XHTTPDownloadReuseCMaxReuseTimes;
    String XHTTPDownloadReuseHMaxRequestTimes;
    String XHTTPDownloadReuseHMaxReusableSecs;
    uint32_t XHTTPDownloadReuseHKeepAlivePeriod = 0;
    int32_t XHTTPDownloadMaxReceiveBufferPerStream = -1; // -1 inherits the main window (omitted); 0 restores the library default
    String XHTTPDownloadServer;
    uint16_t XHTTPDownloadPort = 0;
    tribool XHTTPDownloadTLS;
    StringArray XHTTPDownloadALPN;
    tribool XHTTPDownloadECHEnable;
    String XHTTPDownloadECHConfig;
    String XHTTPDownloadECHQueryServerName;
    String XHTTPDownloadRealityPublicKey;
    String XHTTPDownloadRealityShortID;
    String XHTTPDownloadRealitySpiderX;
    tribool XHTTPDownloadRealitySupportX25519Mlkem768;
    tribool XHTTPDownloadSkipCertVerify;
    String XHTTPDownloadNameCertVerify;
    String XHTTPDownloadFingerprint;
    String XHTTPDownloadCertificate;
    String XHTTPDownloadPrivateKey;
    String XHTTPDownloadServerName;
    String XHTTPDownloadClientFingerprint;

    // VMess mihomo-specific: network=mkcp (mkcp-opts)
    uint32_t MKCPMtu = 0;
    uint32_t MKCPTTI = 0;
    uint32_t MKCPUplinkCapacity = 0;
    uint32_t MKCPDownlinkCapacity = 0;
    bool MKCPCongestion = false;
    uint32_t MKCPWriteBuffer = 0;
    uint32_t MKCPReadBuffer = 0;
    String MKCPSeed;
    String MKCPHeader;

    // VMess mihomo-specific: network=* + tls=true (tlsmirror-opts)
    String TLSMirrorPrimaryKey;
    StringArray TLSMirrorExplicitNonceCipherSuites;
    uint64_t TLSMirrorDeferBaseNs = 0;
    uint64_t TLSMirrorDeferRandomNs = 0;
    tribool TLSMirrorTransportPadding;
    String TLSMirrorConnectionEnrolment;
    String TLSMirrorEmbeddedTrafficGenerator;
    tribool TLSMirrorSequenceWatermarking;

    // VMess mihomo-specific: network=mekya (mekya-opts)
    String MekyaURL;
    int MekyaMaxWriteDelay = 0;
    int MekyaMaxRequestSize = 0;
    int MekyaPollingIntervalInitial = 0;
    int MekyaH2PoolSize = 0;
    uint32_t MekyaMKCPMtu = 0;
    uint32_t MekyaMKCPTTI = 0;
    uint32_t MekyaMKCPUplinkCapacity = 0;
    uint32_t MekyaMKCPDownlinkCapacity = 0;
    bool MekyaMKCPCongestion = false;
    uint32_t MekyaMKCPWriteBuffer = 0;
    uint32_t MekyaMKCPReadBuffer = 0;
    String MekyaMKCPSeed;
    String MekyaMKCPHeader;

    // Trojan-specific
    bool TrojanSSOpts = false;
    String TrojanSSMethod;
    String TrojanSSPassword;

    // Snell-specific
    uint16_t SnellVersion = 0;
    String SnellMode; // v6 only: default / unshaped / unsafe-raw
    String SnellUserKey; // v6 only, sent as the Snell ClientID (mihomo: userkey)
    String ObfsPassword;
    uint16_t ObfsVersion = 0;
    StringArray ObfsAlpn;
    String ObfsFingerprint;
    String ObfsCertificate;
    String ObfsPrivateKey;
    tribool ObfsSkipCertVerify;
    String ObfsNameCertVerify;
    String ObfsVersionHint;
    String ObfsRestlsScript;
    tribool ObfsForceTls12;
    String ObfsUsername;

    // WireGuard-specific
    String SelfIP;
    String SelfIPv6;
    String PublicKey;
    String PrivateKey;
    String PreSharedKey;
    StringArray DnsServers;
    uint16_t Mtu = 0;
    String AllowedIPs = "0.0.0.0/0, ::/0";
    uint16_t KeepAlive = 0;
    String TestUrl;
    String ClientId;
    StringArray Reserved;
    StringArray Peers;
    String DialerProxy;
    tribool RemoteDnsResolve;
    tribool PreferIPv6;
    String AmneziaContentPaddingAddition;
    String AmneziaH1;
    String AmneziaH2;
    String AmneziaH3;
    String AmneziaH4;
    String AmneziaHeaderProtectionKey;
    String AmneziaI1;
    String AmneziaI2;
    String AmneziaI3;
    String AmneziaI4;
    String AmneziaI5;
    String AmneziaItime;
    String AmneziaJ1;
    String AmneziaJ2;
    String AmneziaJ3;
    String AmneziaJC;
    String AmneziaJMax;
    String AmneziaJMin;
    String AmneziaKeepaliveTimeout;
    String AmneziaMaxHandshakeAttempts;
    String AmneziaRejectAfterTime;
    String AmneziaRekeyAfterTime;
    String AmneziaRekeyTimeout;
    String AmneziaS1;
    String AmneziaS2;
    String AmneziaS3;
    String AmneziaS4;
    String AmneziaVersion;
    tribool AmneziaRandomTrailers;
    tribool AmneziaDisableCookies;
    int TestTimeout = 0;
    int Workers = 0;
    int RefreshServerIPInterval = 0;

    // OpenVPN-specific
    String OpenVPNDev;
    StringArray OpenVPNDataCiphers;
    String OpenVPNDataCipherFallback;
    String OpenVPNTLSCrypt;
    String OpenVPNTLSCryptV2;
    String OpenVPNTLSAuth;
    String OpenVPNKeyDirection;
    String CompLZO;
    uint32_t OpenVPNPing = 0;
    uint32_t OpenVPNPingRestart = 0;
    uint32_t OpenVPNHandshakeTimeout = 0;
    int32_t OpenVPNTranWindow = -1;
    StringMap OpenVPNPeerInfo;
    String IPStackMode;
    String IPStackCongestionController;

    // Tailscale-specific
    String TailscaleAuthKey;
    String TailscaleControlURL;
    String TailscaleStateDir;
    tribool TailscaleEphemeral;
    tribool TailscaleAcceptRoutes;
    String TailscaleExitNode;
    tribool TailscaleExitNodeAllowLANAccess;
    tribool TailscaleAcceptDNS;
    tribool TailscaleMagicDNS;
    tribool TailscaleAllowInbound;
    tribool TailscaleAdvertiseExitNode;
    tribool TailscaleExitFakeIP;
    String TailscalePathMode;

    // SSH-specific
    String SSHPrivateKey;
    String SSHPrivateKeyPassphrase;
    StringArray SSHHostKey;
    StringArray SSHHostKeyAlgorithms;

    // ZeroTier-specific
    String ZeroTierNetwork;
    String ZeroTierStateDir;
    String ZeroTierIdentitySecret;
    String ZeroTierPlanet;
    int ZeroTierPhysicalMTU = 0;
    tribool ZeroTierLowBandwidth;
    tribool ZeroTierEncryptedHello;
    int ZeroTierPrimaryPort = 0;
    int ZeroTierSecondaryPort = 0;
    String ZeroTierTCPFallbackMode;
    String ZeroTierTCPFallbackRelay;
    StringArray ZeroTierOrbit;
    String ZeroTierRemoteTraceTarget;
    uint64_t ZeroTierRemoteTraceLevel = 0;

    // Hysteria/Hysteria2-specific
    String Ports;
    String Up;
    String Down;
    uint32_t UpSpeed = 0;
    uint32_t DownSpeed = 0;
    String Auth;
    String AuthStr;
    String Ca;
    String CaStr;
    uint32_t RecvWindowConn = 0;
    uint32_t RecvWindow = 0;
    tribool DisableMtuDiscovery;
    uint32_t HopInterval = 0;
    String Hysteria2HopInterval;
    uint32_t CWND = 0;
    uint32_t UdpMTU = 0;
    uint32_t ObfsMinPacketSize = 0;
    uint32_t ObfsMaxPacketSize = 0;
    uint32_t InitialStreamReceiveWindow = 0;
    uint32_t MaxStreamReceiveWindow = 0;
    uint32_t InitialConnectionReceiveWindow = 0;
    uint32_t MaxConnectionReceiveWindow = 0;
    tribool RealmEnable;
    String RealmServerURL;
    String RealmToken;
    String RealmID;
    StringArray RealmStunServers;
    String RealmSNI;
    tribool RealmSkipCertVerify;
    String RealmFingerprint;
    String RealmCertificate;
    String RealmPrivateKey;
    StringArray RealmALPN;

    // MASQUE-specific
    String MasqueIPv6;
    String MasqueURI;

    // TUIC/AnyTLS related
    String IP;
    String HeartbeatInterval;
    tribool DisableSNI;
    tribool ReduceRTT;
    uint32_t RequestTimeout = 0;
    String UdpRelayMode;
    String CongestionController;
    String BBRProfile;
    uint32_t MaxUdpRelayPacketSize = 0;
    tribool FastOpen;
    uint32_t MaxOpenStreams = 0;
    uint16_t TuicVersion = 0;
    tribool Reuse;
    tribool AnyTLSBlockQUIC;
    tribool DisableReuse;
    String PaddingScheme;
    uint32_t IdleSessionCheckInterval = 0;
    uint32_t IdleSessionTimeout = 0;
    uint32_t MinIdleSession = 0;
    String ClientMetadata;

    // GOST relay-specific
    bool GostRelayForward = false;
    bool GostRelayWS = false;
    String GostRelayWSPath;
    String GostRelayWSHeaders;

    // Mieru-specific
    String PortRange;
    String Multiplexing;
    String PathRoot;
    uint32_t HandshakeTimeout = 0;
    String HandshakeMode;
    String TrafficPattern;

    // Sudoku-specific
    String Key;
    String AEAD;
    int PaddingMin = 0;
    int PaddingMax = 0;
    double PaddingRate = -1; // [0, 1] when set; negative means unset
    String TableType;
    // Sudoku v2 (tsudoku) fields. A non-empty ServerKey selects v2, where Key is
    // the user's private key instead of the shared PSK.
    String ServerKey;
    String UDPMode; // "on" (default), "off" or "force"
    int Conns = 0;  // session pool size, 0 means mihomo's default

    // TrustTunnel-specific
    tribool HealthCheck;
    tribool QUIC;
    tribool H3;
    tribool HTTPMask;
    tribool DisableHTTPMask;
    String HTTPMaskMode;
    tribool HTTPMaskTLS;
    String HTTPMaskHost;
    String HTTPMaskMultiplex;
    tribool EnablePureDownlink;
    String CustomTable;
    StringArray CustomTables;

    // ShadowQuic-specific
    StringArray QUICVersions;
    tribool ZeroRTT;
    int32_t KeepAliveInterval = 0;
    uint32_t MaxDatagramFrameSize = 0;

    // EasyTier-specific
    String EasyTierNetworkName;
    String EasyTierNetworkSecret;
    String EasyTierHostname;
    String EasyTierIPv4;
    tribool EasyTierDHCP;
    StringArray EasyTierPeers;
    StringArray EasyTierListeners;
    tribool EasyTierNoListener;
    StringArray EasyTierMappedListeners;
    StringArray EasyTierExitNodes;
    StringArray EasyTierProxyNetworks;
    String EasyTierInstanceName;
    String EasyTierStateDir;
    tribool EasyTierAcceptDNS;
    tribool EasyTierEnableExitNode;
    tribool EasyTierEnableEncryption;
    String EasyTierEncryptionAlgorithm;
    tribool EasyTierPrivateMode;
    tribool EasyTierLatencyFirst;
    tribool EasyTierDisableP2P;
    tribool EasyTierEnableKCPProxy;
    tribool EasyTierDisableKCPInput;
    tribool EasyTierEnableQUICProxy;
    tribool EasyTierDisableQUICInput;
    String EasyTierTLDDNSZone;
    tribool EasyTierSecureMode;
    String EasyTierLocalPrivateKey;
    String EasyTierLocalPublicKey;

    // Naive-specific
    String NaiveProtocol; // "https" (default), "http" or "quic"
    int NaiveInsecureConcurrency = 0;
    String NaiveExtraHeaders;
    uint32_t NaiveIdleTimeout = 0;
    uint32_t NaiveTunnelTimeout = 0;

    // Tsubasa-specific (mihomo TsubasaOption)
    String TsubasaTransport;      // link-only: "", "udp", "tcp", "faketcp-auto";
                                  // never written to clash YAML (mihomo has no such key)
    StringArray TsubasaServers;   // fallback servers, "host:port"
    String TsubasaPorts;          // "443,8443-8445" (YAML) or plain list (links); mihomo tag ports
    tribool TsubasaRenewFlows;    // mihomo tag renew-flows (cbfc624), link cannot express it
    String TsubasaKeepAlive;      // duration string, "0" disables
    String TsubasaHop;            // duration string
    String TsubasaHello;          // "" or "browser"
    String TsubasaWindow;         // e.g. "340-560"
    String TsubasaPolicy;         // auto/padup/split
    int TsubasaMTU = 0;
    String TsubasaConnWindow;     // e.g. "32M"
    String TsubasaStreamWindow;   // e.g. "8M"
    String TsubasaStreamSendBuffer;
    String TsubasaMaxRate;        // e.g. "100M"
    tribool TsubasaTailRepair;
    tribool TsubasaReorder;
    String TsubasaReorderHold;    // e.g. "40ms"
    int TsubasaReorderDepth = 0;
    int TsubasaFECGen = 0;
    int TsubasaFECMin = 0;
    int TsubasaFECMax = 0;
    String TsubasaFECFlush;       // e.g. "25ms"
    String TsubasaFECAdapt;       // e.g. "2s"
    double TsubasaFECTarget = 0;
    tribool TsubasaCalibrate;
    StringArray TsubasaCalibrateSizes;
    int TsubasaCalibrateMin = 0;
    int TsubasaCalibrateMax = 0;
    int TsubasaCalibrateRepeat = 0;
    String TsubasaCalibrateTimeout;
    String TsubasaCalibrateInterval;
    tribool TsubasaPMTU;
    int TsubasaPaths = 0;
    StringArray TsubasaAlso;      // extra addresses, "IP" or "IP:port"
    tribool TsubasaFEC;
    tribool TsubasaHARQ;
    tribool TsubasaCC;
    tribool TsubasaObfs;
    String TsubasaObfsPrefix;     // none/tls
    String TsubasaAutotune;       // duration string
    String TsubasaLook;           // "" or "quic"
    String TsubasaLookName;       // SNI for QUIC look
    tribool TsubasaRests;
};

#define SS_DEFAULT_GROUP "SSProvider"
#define SSR_DEFAULT_GROUP "SSRProvider"
#define V2RAY_DEFAULT_GROUP "V2RayProvider"
#define VLESS_DEFAULT_GROUP "VLESSProvider"
#define SOCKS_DEFAULT_GROUP "SocksProvider"
#define HTTP_DEFAULT_GROUP "HTTPProvider"
#define TROJAN_DEFAULT_GROUP "TrojanProvider"
#define SNELL_DEFAULT_GROUP "SnellProvider"
#define WG_DEFAULT_GROUP "WireGuardProvider"
#define HYSTERIA_DEFAULT_GROUP "HysteriaProvider"
#define HYSTERIA2_DEFAULT_GROUP "Hysteria2Provider"
#define MASQUE_DEFAULT_GROUP "MasqueProvider"
#define TUIC_DEFAULT_GROUP "TUICProvider"
#define GOST_RELAY_DEFAULT_GROUP "GostRelayProvider"
#define ANYTLS_DEFAULT_GROUP "AnyTLSProvider"
#define OPENVPN_DEFAULT_GROUP "OpenVPNProvider"
#define SSH_DEFAULT_GROUP "SSHProvider"
#define MIERU_DEFAULT_GROUP "MieruProvider"
#define SUDOKU_DEFAULT_GROUP "SudokuProvider"
#define TRUSTTUNNEL_DEFAULT_GROUP "TrustTunnelProvider"
#define TAILSCALE_DEFAULT_GROUP "TailscaleProvider"
#define ZEROTIER_DEFAULT_GROUP "ZeroTierProvider"
#define SHADOWQUIC_DEFAULT_GROUP "ShadowQuicProvider"
#define EASYTIER_DEFAULT_GROUP "EasyTierProvider"
#define NAIVE_DEFAULT_GROUP "NaiveProvider"
#define TSUBASA_DEFAULT_GROUP "TsubasaProvider"

#endif // PROXY_H_INCLUDED
