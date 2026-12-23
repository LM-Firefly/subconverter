#ifndef PROXYGROUP_H_INCLUDED
#define PROXYGROUP_H_INCLUDED

#include "def.h"

// Policy group icon syntax per format:
//   Clash (mihomo):  proxy-group field  icon: <url>
//   Surge:           group parameter   icon-url=<url>   (Surge Mac 6.5.0+)
//   Loon:            group parameter   img-url=<url>
//   QuantumultX:     policy parameter  img-url=<url>
// subconverter custom group definitions accept any of the spellings above,
// either as a trailing parameter or as a pseudo rule "!!ICON=<url>".
namespace group_icon
{
    inline String normalize(const String &value)
    {
        String icon = trimWhitespace(value, true, true);
        if(icon.size() >= 2 && ((icon.front() == '"' && icon.back() == '"') || (icon.front() == '\'' && icon.back() == '\'')))
            icon = trimWhitespace(icon.substr(1, icon.size() - 2), true, true);
        return icon;
    }

    // Parse a "key=value" token (icon=, icon-url=, img-url=, !!ICON=, ...).
    // Returns true when the token carries an icon and the value is not empty.
    inline bool parseToken(const String &token, String &icon)
    {
        String content = trimWhitespace(token, true, true);
        String::size_type pos = content.find('=');
        if(pos == String::npos)
            return false;
        String key = toLower(trimWhitespace(content.substr(0, pos), true, true));
        if(key == "icon" || key == "icon-url" || key == "img-url" || key == "!!icon" || key == "!!icon-url" || key == "!!img-url")
        {
            String value = normalize(content.substr(pos + 1));
            if(value.empty())
                return false;
            icon = std::move(value);
            return true;
        }
        return false;
    }

    // Extract the icon sentinel from a comma separated parameter list.
    inline String extract(const String &params)
    {
        String icon;
        for(const String &item : split(params, ","))
        {
            if(parseToken(item, icon))
                return icon;
        }
        return "";
    }
}

enum class ProxyGroupType
{
    Select,
    URLTest,
    Fallback,
    LoadBalance,
    Relay,
    SSID,
    Smart
};

enum class BalanceStrategy
{
    ConsistentHashing,
    RoundRobin,
    StickySessions
};

struct ProxyGroupConfig
{
    String Name;
    ProxyGroupType Type;
    StrArray Proxies;
    StrArray UsingProvider;
    String Url;
    String Icon; // policy group icon URL, empty when the group has no icon
    Integer Interval = 0;
    Integer Timeout = 0;
    Integer Tolerance = 0;
    BalanceStrategy Strategy = BalanceStrategy::ConsistentHashing;
    Boolean Lazy;
    Boolean DisableUdp;
    Boolean Persistent;
    Boolean EvaluateBeforeUse;

    String TypeStr() const
    {
        switch(Type)
        {
            case ProxyGroupType::Select: return "select";
            case ProxyGroupType::URLTest: return "url-test";
            case ProxyGroupType::LoadBalance: return "load-balance";
            case ProxyGroupType::Fallback: return "fallback";
            case ProxyGroupType::Relay: return "relay";
            case ProxyGroupType::SSID: return "ssid";
            case ProxyGroupType::Smart: return "smart";
        }
        return "";
    }

    String StrategyStr() const
    {
        switch(Strategy)
        {
            case BalanceStrategy::ConsistentHashing: return "consistent-hashing";
            case BalanceStrategy::RoundRobin: return "round-robin";
            case BalanceStrategy::StickySessions: return "sticky-sessions";
        }
        return "";
    }
};

using ProxyGroupConfigs = std::vector<ProxyGroupConfig>;

#endif // PROXYGROUP_H_INCLUDED
