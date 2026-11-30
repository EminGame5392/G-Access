// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.common;

import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AccessGrantTest {
    @Test
    void bindsTheGrantToAnAuthenticatedProfileDestinationAndTimeWindow() {
        UUID player = new UUID(0, 1);
        Instant start = Instant.EPOCH;
        Instant end = start.plusSeconds(30);
        AccessGrant grant = new AccessGrant(player, "anarchy", start, end);
        assertTrue(grant.permits(player, "anarchy", start));
        assertFalse(grant.permits(null, "anarchy", start));
        assertFalse(grant.permits(new UUID(0, 2), "anarchy", start));
        assertFalse(grant.permits(player, "lobby", start));
        assertFalse(grant.permits(player, "anarchy", start.minusNanos(1)));
        assertFalse(grant.permits(player, "anarchy", end));
        assertThrows(IllegalArgumentException.class, () -> new AccessGrant(player, "", start, end));
        assertThrows(IllegalArgumentException.class, () -> new AccessGrant(player, "anarchy", end, end));
    }
}
