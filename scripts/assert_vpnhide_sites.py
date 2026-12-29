#!/usr/bin/env python3
"""Assert that every VPNHide hook sits in the function it belongs to.

usage: assert_vpnhide_sites.py <common-kernel-root>

WHY THIS EXISTS, given that upstream's injector already self-checks.

kpatch/scripts/inject_modern.py is a structural injector, not `patch`: it finds
each target function by name, requires its anchor to occur EXACTLY ONCE inside
that function's span, and fails the run when the anchor is absent or ambiguous.
That is stricter than our own `patch -F0` + grep, and it makes the classic
mislanding -- ghost_notdir.patch going into path_parentat() instead of
path_lookupat() on four kernel versions with every check green -- structurally
impossible for the sites it owns.

So this is not a second opinion on the injector's arithmetic. It is the
assertion that the injector RAN AT ALL, and ran over the tree we are about to
build, which is a different claim. Three ways that breaks with upstream's own
checks still green:

  1. apply.sh is handed the wrong KMI and takes the legacy branch, or a branch
     whose sites are a subset of the modern one. Both exit 0.
  2. A later stage in our pipeline rewrites one of these functions. We apply
     NoMount and then susfs with a re-anchoring surgery; nothing stops a future
     family from touching net/.
  3. Upstream adds a hook in a function nobody here has looked at. That is not
     a failure, but it should be a decision, not a surprise -- so a vpnhide_
     call outside the table below fails the build and names the function.

The table is therefore TWO claims, not one:

  PLACEMENT (every entry): every vpnhide_* reference in a touched file must sit
  inside one of the functions listed for that file. A reference at file scope
  (the #include) is fine. A reference in an unlisted function fails.

  PRESENCE (required=True only): the function must exist AND carry at least one
  vpnhide_* reference. These are the sites whose absence silently reduces
  coverage rather than breaking the build -- the netlink and /proc/net paths an
  app actually reads. A required site missing means we would ship a kernel that
  reports VPNHide active and still answers with the tunnel in it.

Presence is deliberately NOT asserted for the rest. Several sites exist only on
some kernel versions (rtnl_mdb_get, ipv6_route_native_seq_show, the netconf
dumps), and demanding them would fail trees that are in fact correct -- the same
trap assert_guard_sites.py documents for ph_show_smap().

Needles are not literal here. Asserting "this function contains at least one
vpnhide_ call" survives upstream renaming a helper, which it does; asserting
vpnhide_should_hide_dev_hook(ifa->ifa_dev->dev, VPNHIDE_HOOK_INET_FILL) does
not, and a verifier that fails on a rename gets deleted rather than fixed.
"""
import io
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from assert_guard_sites import (  # noqa: E402
    definition_span,
    functions_containing,
    strip_noise,
)

# (file, function, required)
#
# Sourced from kpatch/scripts/inject_modern.py at the ref apply_vpnhide.sh
# pins, plus the two helper injectors it shells out to (fix_socket_hooks.py,
# fix_cmsg_hooks.py). Several files carry the same function name on purpose --
# udp_sendmsg lives in net/ipv4/udp.c and udpv6_sendmsg in net/ipv6/udp.c, and
# listing both per file costs nothing and spares a lookup.
SITES = [
    ('kernel/bpf/syscall.c', 'map_lookup_elem', False),
    ('kernel/bpf/syscall.c', 'bpf_map_do_batch', False),

    ('net/core/dev_ioctl.c', 'dev_ifsioc_locked', True),
    ('net/core/dev_ioctl.c', 'dev_ifname', False),
    ('net/core/dev_ioctl.c', 'dev_ifconf', False),

    ('net/core/fib_rules.c', 'fib_nl_fill_rule', True),
    ('net/core/neighbour.c', 'neigh_get', False),
    ('net/core/net-procfs.c', 'dev_seq_show', True),

    ('net/core/rtnetlink.c', 'rtnl_fill_ifinfo', True),
    ('net/core/rtnetlink.c', 'rtnl_fdb_dump', False),
    ('net/core/rtnetlink.c', 'rtnl_fdb_get', False),
    ('net/core/rtnetlink.c', 'rtnl_mdb_get', False),
    ('net/core/rtnetlink.c', 'rtnl_stats_get', False),
    ('net/core/rtnetlink.c', 'rtnl_fill_statsinfo', False),

    ('net/core/sock.c', 'sock_bindtoindex_locked', False),
    ('net/ethtool/netlink.c', 'ethnl_default_dumpit', False),

    ('net/ipv4/devinet.c', 'inet_fill_ifaddr', True),
    ('net/ipv4/devinet.c', 'inet_select_addr', True),
    ('net/ipv4/devinet.c', 'inet_dump_ifaddr', False),
    # 6.18 renamed inet_dump_ifaddr() to inet_dump_addr(). Both names stay
    # listed and neither is required: the injector resolves whichever the tree
    # has, and demanding a name that only one family uses would fail the
    # others. This entry exists because the rename is exactly the kind of
    # upstream change we want recorded here rather than discovered on a phone.
    ('net/ipv4/devinet.c', 'inet_dump_addr', False),
    ('net/ipv4/devinet.c', 'inet_netconf_fill_devconf', False),
    ('net/ipv4/devinet.c', 'devinet_ioctl', False),

    ('net/ipv4/fib_semantics.c', 'fib_dump_info', True),
    ('net/ipv4/fib_trie.c', 'fib_route_seq_show', True),
    ('net/ipv4/route.c', 'inet_rtm_getroute', True),

    ('net/ipv4/ip_sockglue.c', 'do_ip_setsockopt', False),
    # The IP_PKTINFO cmsg. Required because it is the vector that leaks the
    # tunnel without any lookup at all: a plain recvmsg() with IP_PKTINFO set
    # hands back the interface index the datagram arrived on, and that was
    # MEASURED on an OP15 answering vpn0's own index (15) for a local send --
    # not loopback's, which is what the obvious guess says. An app needs one
    # socket option and no privilege.
    ('net/ipv4/ip_sockglue.c', 'ip_cmsg_recv_pktinfo', True),

    ('net/ipv4/udp.c', 'udp_sendmsg', False),

    ('net/ipv6/addrconf.c', 'inet6_fill_ifaddr', True),
    ('net/ipv6/addrconf.c', 'if6_seq_show', True),
    ('net/ipv6/addrconf.c', 'in6_dump_addrs', False),
    ('net/ipv6/addrconf.c', 'inet6_dump_addr', False),
    ('net/ipv6/addrconf.c', 'inet6_rtm_getaddr', False),
    ('net/ipv6/addrconf.c', 'inet6_netconf_fill_devconf', False),
    ('net/ipv6/addrconf.c', 'ipv6_dev_get_saddr', True),

    ('net/ipv6/addrlabel.c', 'ip6addrlbl_get', False),
    ('net/ipv6/af_inet6.c', '__inet6_bind', False),
    # IPV6_PKTINFO, the v6 half of the same vector.
    ('net/ipv6/datagram.c', 'ip6_datagram_recv_common_ctl', True),
    ('net/ipv6/datagram.c', 'ip6_datagram_recv_specific_ctl', False),
    ('net/ipv6/ip6_fib.c', 'ipv6_route_seq_show', False),
    ('net/ipv6/ip6_fib.c', 'ipv6_route_native_seq_show', False),
    ('net/ipv6/ipv6_sockglue.c', 'do_ipv6_setsockopt', False),
    ('net/ipv6/route.c', 'rt6_fill_node', True),
    ('net/ipv6/route.c', 'inet6_rtm_getroute', False),
    ('net/ipv6/udp.c', 'udpv6_sendmsg', False),

    ('net/sched/cls_api.c', 'tc_ctl_tfilter', False),
    ('net/sched/cls_api.c', 'tc_get_tfilter', False),
    ('net/sched/sch_api.c', 'tc_fill_qdisc', False),
    # The RTM_GETQDISC / RTM_GETTCLASS point queries. Both are one function
    # each on 6.12 and both reject by ifindex before __dev_get_by_index().
    ('net/sched/sch_api.c', 'tc_get_qdisc', False),
    ('net/sched/sch_api.c', 'tc_ctl_tclass', False),

    # net/socket.c is reached through fix_socket_hooks.py, which targets the
    # __sys_* helpers. On trees where an entrypoint is still implemented
    # straight out of SYSCALL_DEFINEn(), inject_modern.py's function_span()
    # resolves the macro instead -- so both shapes have to be allowed, and
    # definition_span() below finds the macro body under the bare name.
    ('net/socket.c', '__sys_bind', False),
    ('net/socket.c', '__sys_bind_socket', False),
    ('net/socket.c', '__sys_connect', False),
    ('net/socket.c', '__sys_getsockname', True),
    ('net/socket.c', '__sys_getpeername', True),
    ('net/socket.c', '__sys_listen', False),
    ('net/socket.c', '__sys_listen_socket', False),
    ('net/socket.c', '__sys_setsockopt', False),
    ('net/socket.c', '__sys_getsockopt', False),
    ('net/socket.c', 'setsockopt', False),
]

CALL = re.compile(r'\bvpnhide_[a-z0-9_]+')


def allowed_map():
    out = {}
    for path, func, _ in SITES:
        out.setdefault(path, set()).add(func)
    return out


def required_sites():
    return [(p, f) for p, f, req in SITES if req]


def spans_for(clean, names):
    """Every (name, span) we can locate, longest name first.

    Longest first matters: __sys_bind_socket contains __sys_bind as a
    substring, but definition_span() anchors on a word boundary followed by
    `(`, so the two never collide. Sorting is for stable reporting.
    """
    out = []
    for name in sorted(names, key=len, reverse=True):
        span = definition_span(clean, name)
        if span:
            out.append((name, span))
    return out


def main():
    if len(sys.argv) != 2:
        print('usage: assert_vpnhide_sites.py <common-kernel-root>',
              file=sys.stderr)
        return 2
    root = sys.argv[1].rstrip('/')
    allowed = allowed_map()
    bad = []
    placed = 0
    files_seen = 0

    found = subprocess.run(['grep', '-rlE', '--include=*.c', r'\bvpnhide_',
                            'fs', 'kernel', 'mm', 'net', 'security', 'drivers/net'],
                           cwd=root, capture_output=True, text=True).stdout.split()
    for path in sorted(found):
        if path not in allowed and not path.startswith('security/vpnhide/'):
            bad.append('%s: carries a vpnhide_ call but is not in SITES. Read the '
                       'site, and if it is wanted, add it.' % path)

    for path in sorted(allowed):
        try:
            raw = io.open(root + '/' + path, encoding='utf-8',
                          errors='replace').read()
        except IOError:
            # Not every file exists on every tree (net/ethtool/ arrived in
            # 5.6, net/ipv6/datagram.c has always been there). A file we
            # cannot read carries no hook to misplace; a REQUIRED site in it
            # is caught by the presence pass below.
            continue
        if 'vpnhide' not in raw:
            continue
        files_seen += 1
        clean = strip_noise(raw)
        spans = spans_for(clean, allowed[path])

        for m in CALL.finditer(clean):
            holder = next((name for name, (a, b) in spans
                           if a <= m.start() < b), None)
            if holder:
                placed += 1
                continue
            # Name where it actually went. "Not in the allowed set" sends the
            # reader back to the kernel source to find out what the set should
            # have been; naming the holder is the whole answer, and when the
            # holder is a function that reads right, the fix is to add it here.
            holders = functions_containing(clean, raw, m.group(0))
            bad.append(
                '%s: %s is in %s, which this table does not list for the '
                'file (it allows %s). Either the injector placed it somewhere '
                'new, or upstream added a hook site -- read the site, and if '
                'it is wanted, add it to SITES.'
                % (path, m.group(0),
                   ', '.join('%s()' % n for n in holders) or
                   'no function (file scope)',
                   ', '.join('%s()' % n for n in sorted(allowed[path]))))

    for path, func in required_sites():
        try:
            raw = io.open(root + '/' + path, encoding='utf-8',
                          errors='replace').read()
        except IOError:
            bad.append('%s: missing, so the required hook in %s() cannot be '
                       'verified' % (path, func))
            continue
        clean = strip_noise(raw)
        span = definition_span(clean, func)
        if not span:
            bad.append('%s: cannot locate %s(), so its required hook cannot '
                       'be verified -- an unverifiable site is a check that '
                       'is not running' % (path, func))
            continue
        body = clean[span[0]:span[1]]
        if not CALL.search(body):
            where = sorted({m.group(0) for m in CALL.finditer(clean)})
            bad.append(
                '%s: %s() carries no vpnhide_ call. This is a load-bearing '
                'site -- without it the kernel reports VPNHide active and '
                'still answers with the tunnel in it. The file does carry: %s'
                % (path, func, ', '.join(where) or 'nothing'))

    # Two refs to the same helper in the same unlisted function produce the
    # same sentence twice, which reads like two problems.
    seen = set()
    bad = [line for line in bad
           if not (line in seen or seen.add(line))]
    for line in bad:
        print('::error::apply_vpnhide: ' + line)
    if bad:
        return 1
    print('   %d vpnhide hook(s) verified in-function across %d file(s); '
          'all %d required site(s) present'
          % (placed, files_seen, len(required_sites())))
    return 0


if __name__ == '__main__':
    sys.exit(main())
