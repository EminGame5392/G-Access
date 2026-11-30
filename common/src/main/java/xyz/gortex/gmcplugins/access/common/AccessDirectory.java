// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.common;

import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

public final class AccessDirectory {
    private final int limit;
    private volatile Map<Scope, AccessGrant> grants = Collections.emptyMap();

    public AccessDirectory(int limit) {
        if (limit < 1 || limit > 100_000) {
            throw new IllegalArgumentException("Лимит допусков должен быть от 1 до 100000.");
        }
        this.limit = limit;
    }

    public synchronized void replace(Collection<AccessGrant> entries) {
        Objects.requireNonNull(entries);
        Map<Scope, AccessGrant> next = new HashMap<>();
        for (AccessGrant grant : entries) {
            Scope key = new Scope(grant.profile(), grant.destination());
            if (next.size() >= limit || next.putIfAbsent(key, grant) != null) {
                throw new IllegalArgumentException("Повторяющийся допуск или превышен лимит.");
            }
        }
        grants = Collections.unmodifiableMap(next);
    }

    public synchronized boolean revoke(UUID profile, String destination) {
        Scope key = new Scope(Objects.requireNonNull(profile), Objects.requireNonNull(destination));
        if (!grants.containsKey(key)) {
            return false;
        }
        Map<Scope, AccessGrant> next = new HashMap<>(grants);
        next.remove(key);
        grants = Collections.unmodifiableMap(next);
        return true;
    }

    public boolean permits(UUID verifiedProfile, String destination, Instant now) {
        if (verifiedProfile == null || destination == null || now == null) {
            return false;
        }
        AccessGrant grant = grants.get(new Scope(verifiedProfile, destination));
        return grant != null && grant.permits(verifiedProfile, destination, now);
    }

    private static final class Scope {
        private final UUID profile;
        private final String destination;

        private Scope(UUID profile, String destination) {
            this.profile = profile;
            this.destination = destination;
        }

        @Override
        public boolean equals(Object other) {
            if (other == this) {
                return true;
            }
            if (!(other instanceof Scope)) {
                return false;
            }
            Scope scope = (Scope) other;
            return profile.equals(scope.profile) && destination.equals(scope.destination);
        }

        @Override
        public int hashCode() {
            return 31 * profile.hashCode() + destination.hashCode();
        }
    }
}
