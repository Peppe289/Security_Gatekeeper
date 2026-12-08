package io.github.peppe289.security_gatekeeper.core.ratelimit;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Which addresses share a rate-limit budget. */
class ClientKeyTest {

    @ParameterizedTest
    @ValueSource(strings = {"203.0.113.9", "10.0.0.1", "0.0.0.0"})
    void ipv4AddressIsItsOwnClient(String address) {
        assertEquals(address, ClientKey.of(address));
    }

    @ParameterizedTest
    @CsvSource({
            "2001:db8:0:1:aaaa:bbbb:cccc:dddd, 2001:db8:0:1::/64",
            "2001:db8:0:1::1,                  2001:db8:0:1::/64",
            "2001:DB8:0:1::FFFF,               2001:db8:0:1::/64",
            "::1,                              0:0:0:0::/64",
            "ffff:8001:80:ff00::,              ffff:8001:80:ff00::/64",
            "fe80::1%eth0,                     fe80:0:0:0::/64",
            "fe80::1%2,                        fe80:0:0:0::/64",
    })
    void ipv6AddressCountsAsItsSlash64(String address, String key) {
        assertEquals(key, ClientKey.of(address));
    }

    /** One host rotating through its /64 is a single client, a different /64 is another. */
    @Test
    void addressesOfTheSameSlash64ShareTheKey() {
        assertEquals(ClientKey.of("2001:db8:0:1::a"), ClientKey.of("2001:db8:0:1:ffff:ffff:ffff:ffff"));
        assertEquals("2001:db8:0:2::/64", ClientKey.of("2001:db8:0:2::a"));
    }

    @Test
    void ipv4MappedAddressIsTheIpv4Client() {
        assertEquals("192.0.2.1", ClientKey.of("::ffff:192.0.2.1"));
    }

    /** The server reports dotted quads: shorthand forms are not expanded, so they stay distinct. */
    @ParameterizedTest
    @ValueSource(strings = {"127.1", "2130706433"})
    void ipv4IsNotParsed(String address) {
        assertEquals(address, ClientKey.of(address));
    }

    @ParameterizedTest
    @ValueSource(strings = {"client-1", "not:an:address", "2001:db8::1::2", ""})
    void anythingElseIsKeptAsIs(String value) {
        assertEquals(value, ClientKey.of(value));
    }
}
