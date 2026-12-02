// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.velocity;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class InvitationStoreTest {
    @TempDir Path home;

    @Test
    void checksBindingAndDenialAndPreservesRedemptionAndRevokeAcrossRestart() throws Exception {
        Path file = home.resolve("invitations.tsv");
        var store = new InvitationStore(file);
        UUID profile = UUID.randomUUID();
        var issued = store.issue("survival", 60, 120, 2, profile, 100);
        assertFalse(Files.readString(file).contains(issued.code()));
        assertFalse(store.permits(profile, "survival", 101));
        assertFalse(store.redeem("wrong", profile, 101, server -> true).isPresent());
        assertFalse(store.redeem(issued.code(), UUID.randomUUID(), 101, server -> true).isPresent());
        assertFalse(store.redeem(issued.code(), profile, 101, server -> false).isPresent());
        assertTrue(store.redeem(issued.code(), profile, 101, "survival"::equals).isPresent());
        var restarted = new InvitationStore(file);
        assertTrue(restarted.permits(profile, "survival", 101));
        assertFalse(restarted.permits(profile, "survival", 221));
        assertFalse(restarted.redeem(issued.code(), profile, 102, server -> true).isPresent());
        assertFalse(restarted.revoke(UUID.randomUUID(), 103));
        assertTrue(restarted.revoke(issued.id(), 103));
        assertFalse(new InvitationStore(file).permits(profile, "survival", 104));
    }

    @Test
    void oneUseIsAtomicAndAnExpiredCodeDoesNotProduceAccess() throws Exception {
        Path file = home.resolve("invitations.tsv");
        var store = new InvitationStore(file);
        var expired = store.issue("survival", 1, 0, 1, null, 100);
        assertFalse(store.redeem(expired.code(), UUID.randomUUID(), 101, server -> true).isPresent());
        var single = store.issue("survival", 0, 0, 1, null, 101);
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var first = pool.submit(() -> {
                start.await();
                return store.redeem(single.code(), UUID.randomUUID(), 102, server -> true).isPresent();
            });
            var second = pool.submit(() -> {
                start.await();
                return store.redeem(single.code(), UUID.randomUUID(), 102, server -> true).isPresent();
            });
            start.countDown();
            assertTrue(first.get() ^ second.get());
        }
        assertFalse(new InvitationStore(file).redeem(single.code(), UUID.randomUUID(), 103, server -> true).isPresent());
        assertThrows(IllegalArgumentException.class, () -> store.issue("survival", -1, 0, 1, null, 100));
        Files.writeString(file, "gaccess-invites-v1\nG\tmalformed");
        assertThrows(IOException.class, () -> new InvitationStore(file));
    }
}
