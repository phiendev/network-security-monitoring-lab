module NSMLab;

export {
    redef enum Notice::Type += {
        Lateral_Movement_Activity,
    };
}

const victim_web_net: subnet = 172.29.0.0/24;
const victim_internal_net: subnet = 172.31.0.0/24;

global lateral_ports: table[addr] of set[port] &create_expire=120sec;
global lateral_notified: set[addr] &create_expire=120sec;

event new_connection(c: connection)
{
    local src = c$id$orig_h;
    local dst = c$id$resp_h;
    if ( !(src in victim_web_net) || !(dst in victim_internal_net) )
        return;

    if ( src in lateral_notified )
        return;

    if ( src !in lateral_ports )
        lateral_ports[src] = set();
    add lateral_ports[src][c$id$resp_p];

    if ( |lateral_ports[src]| >= 3 )
    {
        add lateral_notified[src];
        NOTICE([$note=Lateral_Movement_Activity,
                $msg=fmt("Possible lateral movement: %s contacted %s on %d ports", src, dst, |lateral_ports[src]|),
                $src=src, $dst=dst]);
    }
}
