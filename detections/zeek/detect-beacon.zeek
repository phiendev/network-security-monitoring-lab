module NSMLab;

export {
    redef enum Notice::Type += {
        C2_Beacon_Activity,
    };
}

# Repeated connections with a regular interval between the same endpoints.
type BeaconKey: record {
    src: addr;
    dst: addr;
    dport: port;
};

global beacon_times: table[BeaconKey] of vector of time &create_expire=120sec;
global beacon_notified: set[BeaconKey] &create_expire=120sec;

event new_connection(c: connection)
{
    local key = BeaconKey($src=c$id$orig_h, $dst=c$id$resp_h, $dport=c$id$resp_p);
    if ( key in beacon_notified )
        return;

    if ( key !in beacon_times )
        beacon_times[key] = vector();
    beacon_times[key] += network_time();

    local n = |beacon_times[key]|;
    if ( n < 4 )
        return;

    local start = 0;
    if ( n > 12 )
        start = n - 12;

    local i = start;
    while ( i + 3 < n )
    {
        local t0 = beacon_times[key][i];
        local t1 = beacon_times[key][i + 1];
        local t2 = beacon_times[key][i + 2];
        local t3 = beacon_times[key][i + 3];

        local iv1 = t1 - t0;
        local iv2 = t2 - t1;
        local iv3 = t3 - t2;

        local min_iv = iv1;
        local max_iv = iv1;
        if ( iv2 < min_iv ) min_iv = iv2;
        if ( iv2 > max_iv ) max_iv = iv2;
        if ( iv3 < min_iv ) min_iv = iv3;
        if ( iv3 > max_iv ) max_iv = iv3;

        if ( min_iv >= 2sec && max_iv <= 60sec && (max_iv - min_iv) <= 1sec )
        {
            add beacon_notified[key];
            NOTICE([$note=C2_Beacon_Activity,
                    $msg=fmt("Possible C2 beaconing: %s -> %s:%s, %d connections at regular intervals", key$src, key$dst, key$dport, n),
                    $src=key$src, $dst=key$dst]);
            return;
        }
        ++i;
    }
}
