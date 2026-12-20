module NSMLab;

export {
    redef enum Notice::Type += {
        DNS_Tunnel_Activity,
    };
}

# Track long/encoded DNS names per source; suppress duplicate notices per source.
global dns_long_queries: table[addr] of count &default=0 &create_expire=120sec;
global dns_unique_names: table[addr] of set[string] &create_expire=120sec;
global dns_notified: set[addr] &create_expire=120sec;

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
{
    local src = c$id$orig_h;
    local q_lower = to_lower(query);
    local is_long = |query| >= 40;
    local is_tunnel_domain = /\.tunnel\.lab$/ in q_lower;

    if ( !is_long && !is_tunnel_domain )
        return;

    if ( src !in dns_unique_names )
        dns_unique_names[src] = set();
    add dns_unique_names[src][q_lower];

    if ( is_long )
        ++dns_long_queries[src];

    if ( (dns_long_queries[src] >= 5 || |dns_unique_names[src]| >= 5) && src !in dns_notified )
    {
        add dns_notified[src];
        NOTICE([$note=DNS_Tunnel_Activity,
                $msg=fmt("Possible DNS tunneling from %s: %d long queries, %d unique names", src, dns_long_queries[src], |dns_unique_names[src]|),
                $src=src]);
    }
}
