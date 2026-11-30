// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.common;

import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AccessDirectoryTest {
    private final UUID first = new UUID(0, 1);
    private final UUID second = new UUID(0, 2);
    private final Instant starts = Instant.EPOCH;
    private final Instant expires = starts.plusSeconds(30);

    @Test
    void rejectsDuplicateOrOversizeSnapshotsWithoutChangingPreviousGrants() {
        AccessDirectory directory = new AccessDirectory(2);
        AccessGrant one = grant(first, "one");
        AccessGrant two = grant(second, "one");
        AccessGrant three = grant(first, "two");
        directory.replace(Arrays.asList(one, two));
        assertThrows(IllegalArgumentException.class, () -> directory.replace(Arrays.asList(one, one)));
        assertThrows(IllegalArgumentException.class, () -> directory.replace(Arrays.asList(one, two, three)));
        assertTrue(directory.permits(first, "one", starts));
        assertTrue(directory.permits(second, "one", starts));
        assertFalse(directory.permits(first, "two", starts));
        directory.replace(Collections.singletonList(three));
        assertFalse(directory.permits(first, "one", starts));
        assertTrue(directory.permits(first, "two", starts));
    }

    @Test
    void revocationIsScopedAndExpiredOrMissingIdentityGrantsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new AccessDirectory(0));
        assertThrows(IllegalArgumentException.class, () -> new AccessDirectory(100_001));
        AccessDirectory directory = new AccessDirectory(2);
        directory.replace(Arrays.asList(grant(first, "one"), grant(first, "two")));
        assertFalse(directory.permits(null, "one", starts));
        assertFalse(directory.permits(first, null, starts));
        assertFalse(directory.permits(first, "one", null));
        assertFalse(directory.permits(first, "one", expires));
        assertTrue(directory.revoke(first, "one"));
        assertFalse(directory.revoke(first, "one"));
        assertTrue(directory.permits(first, "two", starts));
    }

    private AccessGrant grant(UUID profile, String server) {
        return new AccessGrant(profile, server, starts, expires);
    }
}
