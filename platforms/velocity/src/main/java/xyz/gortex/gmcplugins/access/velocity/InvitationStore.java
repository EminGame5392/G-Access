// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.velocity;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Predicate;

final class InvitationStore {
    private static final int CAPACITY = 2048;
    private static final int MAX_BYTES = 524_288;
    private final Path file;
    private final SecureRandom rng = new SecureRandom();
    private volatile State state;

    InvitationStore(Path file) throws IOException {
        this.file = file;
        this.state = load(file);
    }

    synchronized Issued issue(String server, long claimSeconds, long grantSeconds, int uses, UUID bound, long now)
            throws IOException {
        if (!server.matches("[a-zA-Z0-9_-]{1,64}") || !validDuration(claimSeconds) || !validDuration(grantSeconds)
                || uses < 1 || uses > 1000) {
            throw new IllegalArgumentException("Недопустимый сервер, срок или число применений.");
        }
        Map<String, Invite> invites = liveInvites(now);
        if (invites.size() >= CAPACITY) {
            throw new IllegalArgumentException("Хранилище приглашений заполнено.");
        }
        byte[] random = new byte[24];
        rng.nextBytes(random);
        String code = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        UUID id = UUID.randomUUID();
        invites.put(digest(code), new Invite(id, server, bound, expires(now, claimSeconds), grantSeconds, uses));
        commit(new State(invites, liveGrants(now)));
        return new Issued(id, code);
    }

    synchronized Optional<Redemption> redeem(String code, UUID profile, long now, Predicate<String> eligible)
            throws IOException {
        if (!code.matches("[A-Za-z0-9_-]{32}")) {
            return Optional.empty();
        }
        String key = digest(code);
        Map<String, Invite> invites = liveInvites(now);
        Invite invite = invites.get(key);
        if (invite == null || (invite.bound != null && !invite.bound.equals(profile))
                || !eligible.test(invite.server)) {
            return Optional.empty();
        }
        List<Grant> grants = liveGrants(now);
        if (grants.size() >= CAPACITY || grants.stream().anyMatch(grant ->
                grant.id.equals(invite.id) && grant.profile.equals(profile))) {
            return Optional.empty();
        }
        grants.add(new Grant(invite.id, invite.server, profile, expires(now, invite.grantSeconds)));
        if (invite.uses == 1) {
            invites.remove(key);
        } else {
            invites.put(key, new Invite(invite.id, invite.server, invite.bound, invite.until,
                    invite.grantSeconds, invite.uses - 1));
        }
        commit(new State(invites, grants));
        return Optional.of(new Redemption(invite.id, invite.server));
    }

    synchronized boolean revoke(UUID id, long now) throws IOException {
        Map<String, Invite> invites = liveInvites(now);
        List<Grant> grants = liveGrants(now);
        boolean removedInvite = invites.values().removeIf(invite -> invite.id.equals(id));
        boolean removedGrant = grants.removeIf(grant -> grant.id.equals(id));
        if (removedInvite || removedGrant) {
            commit(new State(invites, grants));
        }
        return removedInvite || removedGrant;
    }

    boolean permits(UUID profile, String server, long now) {
        return state.expiryByProfile.getOrDefault(new Scope(profile, server), Long.MIN_VALUE) > now;
    }

    private static long expires(long now, long seconds) {
        return seconds == 0 ? Long.MAX_VALUE : Math.addExact(now, seconds);
    }

    private static boolean validDuration(long seconds) {
        return seconds >= 0 && seconds <= 31_536_000;
    }

    private Map<String, Invite> liveInvites(long now) {
        Map<String, Invite> invites = new HashMap<>(state.invites);
        invites.values().removeIf(invite -> invite.until <= now);
        return invites;
    }

    private List<Grant> liveGrants(long now) {
        List<Grant> grants = new ArrayList<>(state.grants);
        var claimable = new java.util.HashSet<UUID>();
        state.invites.values().stream().filter(invite -> invite.until > now)
                .forEach(invite -> claimable.add(invite.id));
        grants.removeIf(grant -> grant.until <= now && !claimable.contains(grant.id));
        return grants;
    }

    private void commit(State next) throws IOException {
        var text = new StringBuilder("gaccess-invites-v1\n");
        next.invites.forEach((hash, i) -> text.append("I\t").append(hash).append('\t').append(i.id).append('\t')
                .append(i.server).append('\t').append(i.bound == null ? "-" : i.bound).append('\t')
                .append(i.until).append('\t').append(i.grantSeconds).append('\t').append(i.uses).append('\n'));
        next.grants.forEach(g -> text.append("G\t").append(g.id).append('\t').append(g.server).append('\t')
                .append(g.profile).append('\t').append(g.until).append('\n'));
        byte[] payload = text.toString().getBytes(StandardCharsets.US_ASCII);
        if (payload.length > MAX_BYTES) {
            throw new IOException("Хранилище приглашений заполнено.");
        }
        Path temp = Files.createTempFile(file.getParent(), "gaccess-", ".tmp");
        try {
            try (FileChannel output = FileChannel.open(temp, StandardOpenOption.WRITE)) {
                var buffer = ByteBuffer.wrap(payload);
                while (buffer.hasRemaining()) {
                    output.write(buffer);
                }
                output.force(true);
            }
            Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            state = next;
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    private static State load(Path file) throws IOException {
        Map<String, Invite> invites = new HashMap<>();
        List<Grant> grants = new ArrayList<>();
        if (Files.notExists(file)) {
            return new State(invites, grants);
        }
        if (!Files.isRegularFile(file) || Files.size(file) > MAX_BYTES) {
            throw new IOException("Некорректное хранилище приглашений.");
        }
        try (var input = Files.newBufferedReader(file, StandardCharsets.US_ASCII)) {
            if (!"gaccess-invites-v1".equals(input.readLine())) {
                throw new IOException("Неизвестная версия хранилища приглашений.");
            }
            for (String line; (line = input.readLine()) != null;) {
                String[] row = line.split("\t", -1);
                if (row.length == 8 && row[0].equals("I") && row[1].matches("[0-9a-f]{64}")
                        && row[3].matches("[a-zA-Z0-9_-]{1,64}") && invites.size() < CAPACITY) {
                    Invite invite = new Invite(UUID.fromString(row[2]), row[3], "-".equals(row[4]) ? null
                            : UUID.fromString(row[4]), Long.parseLong(row[5]), Long.parseLong(row[6]),
                            Integer.parseInt(row[7]));
                    if (invites.putIfAbsent(row[1], invite) != null || !validDuration(invite.grantSeconds)
                            || invite.uses < 1 || invite.uses > 1000) {
                        throw new IOException("Некорректное приглашение.");
                    }
                } else if (row.length == 5 && row[0].equals("G") && row[2].matches("[a-zA-Z0-9_-]{1,64}")
                        && grants.size() < CAPACITY) {
                    grants.add(new Grant(UUID.fromString(row[1]), row[2], UUID.fromString(row[3]),
                            Long.parseLong(row[4])));
                } else {
                    throw new IOException("Некорректная запись приглашения.");
                }
            }
        } catch (IllegalArgumentException damage) {
            throw new IOException("Повреждено хранилище приглашений.", damage);
        }
        return new State(invites, grants);
    }

    private static String digest(String code) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(code.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    record Issued(UUID id, String code) {}
    record Redemption(UUID id, String server) {}
    private record Invite(UUID id, String server, UUID bound, long until, long grantSeconds, int uses) {}
    private record Grant(UUID id, String server, UUID profile, long until) {}
    private record Scope(UUID profile, String server) {}

    private static final class State {
        final Map<String, Invite> invites;
        final List<Grant> grants;
        final Map<Scope, Long> expiryByProfile;

        State(Map<String, Invite> invites, List<Grant> grants) {
            this.invites = Map.copyOf(invites);
            this.grants = List.copyOf(grants);
            var expiry = new HashMap<Scope, Long>();
            grants.forEach(grant -> expiry.merge(new Scope(grant.profile, grant.server), grant.until, Math::max));
            this.expiryByProfile = Map.copyOf(expiry);
        }
    }
}
