package io.github.peppe289.security_gatekeeper.core.ratelimit;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/**
 * The client a rate limit counts: its IPv4 address, or the /64 prefix of its IPv6 one.
 *
 * <p>An IPv6 host is usually given a whole /64 (2^64 addresses) and can pick a new one for
 * every request. Counting single addresses would give it a fresh budget each time, and let it
 * fill the bucket registry on its own, after which new clients are refused. A /64 is the
 * smallest block an ISP assigns, so it stands for one subscriber: the devices behind it share
 * one budget, as they would behind an IPv4 NAT.
 */
public final class ClientKey {

    private static final int PREFIX_GROUPS = 4; // 4 × 16 bits = /64
    /** A link-local zone ({@code fe80::1%eth0}) is not part of the prefix. */
    private static final Pattern ZONE = Pattern.compile("%.*");

    private ClientKey() {
    }

    /**
     * @param address an IP literal, as the server reports the peer's address
     * @return the address itself for IPv4 (also when written as IPv4-mapped IPv6), the /64
     *         prefix for IPv6 (e.g. {@code 2001:db8:0:1::/64}), and anything that is not an IP
     *         literal unchanged
     */
    /*@ public normal_behavior
      @   requires address != null;
      @   ensures \result != null;
      @ pure
      @*/
    //@ skipesc // body relies on InetAddress, Pattern and StringBuilder, which have no usable JML specification; covered by ClientKeyTest
    public static String of(String address) {
        if (address.indexOf(':') < 0) {
            // IPv4, or not an IP: kept as written. Only a shortcut, the hot path being IPv4:
            // parsing would reject it below too, at the cost of an exception per request.
            return address;
        }
        InetAddress parsed;
        try {
            // In brackets the name can only be an IPv6 literal: it is parsed, never looked up in
            // the DNS. (InetAddress.ofLiteral would say so directly, but it needs Java 22 and
            // OpenJML compiles core with Java 21.)
            parsed = InetAddress.getByName("[" + ZONE.matcher(address).replaceFirst("") + "]");
        } catch (UnknownHostException e) {
            return address;
        }
        if (parsed instanceof Inet4Address v4) {
            return v4.getHostAddress();
        }
        byte[] bytes = parsed.getAddress();
        StringBuilder prefix = new StringBuilder();
        for (int group = 0; group < PREFIX_GROUPS; group++) {
            int value = (bytes[2 * group] & 0xff) << 8 | bytes[2 * group + 1] & 0xff;
            prefix.append(Integer.toHexString(value)).append(':');
        }
        return prefix.append(":/64").toString();
    }
}
