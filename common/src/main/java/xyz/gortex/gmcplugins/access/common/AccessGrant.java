// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.common;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class AccessGrant {
    private final UUID verifiedProfile;
    private final String server;
    private final Instant startsAt;
    private final Instant expiresAt;

    public AccessGrant(UUID verifiedProfile, String server, Instant startsAt, Instant expiresAt) {
        this.verifiedProfile = Objects.requireNonNull(verifiedProfile);
        this.server = Objects.requireNonNull(server);
        this.startsAt = Objects.requireNonNull(startsAt);
        this.expiresAt = Objects.requireNonNull(expiresAt);
        if (server.isEmpty() || !expiresAt.isAfter(startsAt)) {
            throw new IllegalArgumentException("Нужен целевой сервер и положительный срок допуска.");
        }
    }

    public boolean permits(UUID authenticatedProfile, String destination, Instant now) {
        return verifiedProfile.equals(authenticatedProfile) && server.equals(destination)
                && !now.isBefore(startsAt) && now.isBefore(expiresAt);
    }

    UUID profile() { return verifiedProfile; }
    String destination() { return server; }
}
