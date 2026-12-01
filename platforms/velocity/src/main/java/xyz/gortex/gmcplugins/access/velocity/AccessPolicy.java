// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.velocity;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import xyz.gortex.gmcplugins.access.common.AccessDirectory;
import xyz.gortex.gmcplugins.access.common.AccessGrant;

record AccessPolicy(Set<String> protectedServers, AccessDirectory directory, AccessDirectory deniedProfiles,
                    boolean deniedAll, String providerId,
                    String entryServer, int revokeTimeoutSeconds, boolean invitationsEnabled) {
    static final String VELOCITY_PROVIDER = "velocity";
    private static final int DEFAULT_REVOKE_TIMEOUT = 5;
    static final AccessPolicy DENIED =
            unmanaged(true);
    private static final AccessPolicy DISABLED =
            unmanaged(false);
    private static final int MAX_BYTES = 256 * 1024;
    private static final int MAX_GRANTS = 2048;

    private static AccessPolicy unmanaged(boolean deniedAll) {
        return new AccessPolicy(Set.of(), new AccessDirectory(1), new AccessDirectory(1),
                deniedAll, VELOCITY_PROVIDER, "", DEFAULT_REVOKE_TIMEOUT, false);
    }

    static AccessPolicy read(InputStream input, Set<String> registeredServers) throws IOException {
        byte[] bytes = input.readNBytes(MAX_BYTES + 1);
        if (bytes.length > MAX_BYTES) {
            throw new IllegalArgumentException("Файл допуска превышает 256 КиБ.");
        }

        Properties properties = new Properties() {
            @Override
            public synchronized Object put(Object key, Object value) {
                if (containsKey(key)) {
                    throw new IllegalArgumentException("Повторяющийся ключ настройки.");
                }
                return super.put(key, value);
            }
        };
        properties.load(new ByteArrayInputStream(bytes));
        String enabled = properties.getProperty("enabled", "").strip();
        if ("false".equals(enabled)) {
            return DISABLED;
        }
        if (!"true".equals(enabled)) {
            throw new IllegalArgumentException("Нужно указать enabled=true или enabled=false.");
        }
        String provider = properties.getProperty("identity-provider", VELOCITY_PROVIDER).strip();
        if (!provider.matches("[a-z][a-z0-9_-]{0,63}")) {
            throw new IllegalArgumentException("Нужен идентификатор плагина в identity-provider.");
        }

        Set<String> protectedServers = new HashSet<>();
        for (String value : properties.getProperty("protected-servers", "").split(",", -1)) {
            String server = value.strip();
            if (!registeredServers.contains(server) || !protectedServers.add(server)) {
                throw new IllegalArgumentException("Укажите уникальные имена серверов из velocity.toml.");
            }
        }
        String entryServer = properties.getProperty("entry-server", "").strip();
        if (!entryServer.isEmpty() && (!registeredServers.contains(entryServer)
                || protectedServers.contains(entryServer))) {
            throw new IllegalArgumentException("Сервер входа должен существовать и быть доступен без допуска.");
        }
        int timeout = Integer.parseInt(properties.getProperty("revoke-timeout-seconds",
                Integer.toString(DEFAULT_REVOKE_TIMEOUT)).strip());
        if (timeout < 1 || timeout > 30) {
            throw new IllegalArgumentException("Таймаут перевода должен быть от 1 до 30 секунд.");
        }
        String invitationSetting = properties.getProperty("invitations-enabled", "false").strip();
        if (!"true".equals(invitationSetting) && !"false".equals(invitationSetting)) {
            throw new IllegalArgumentException("Для invitations-enabled требуется true или false.");
        }
        boolean invitations = "true".equals(invitationSetting);
        if (invitations && entryServer.isEmpty()) {
            throw new IllegalArgumentException("Для приглашений нужен сервер входа.");
        }

        var grants = new ArrayList<AccessGrant>();
        var denies = new ArrayList<AccessGrant>();
        for (String key : properties.stringPropertyNames()) {
            if (key.equals("enabled") || key.equals("protected-servers") || key.equals("identity-provider")
                    || key.equals("entry-server") || key.equals("revoke-timeout-seconds")
                    || key.equals("invitations-enabled")) {
                continue;
            }
            if (grants.size() + denies.size() == MAX_GRANTS) {
                throw new IllegalArgumentException("Превышен общий лимит записей допуска и запрета.");
            }
            if (key.matches("grant\\.[1-9][0-9]{0,5}")) {
                String[] fields = properties.getProperty(key).split(",", -1);
                if (fields.length != 4) {
                    throw new IllegalArgumentException("Для допуска нужны UUID, сервер, начало и окончание.");
                }
                grants.add(interval(fields, protectedServers));
            } else if (key.matches("deny\\.[1-9][0-9]{0,5}")) {
                String[] fields = properties.getProperty(key).split(",", 6);
                if (fields.length != 6 || !validMetadata(fields[4].strip(), 64)
                        || !validMetadata(fields[5].strip(), 160)) {
                    throw new IllegalArgumentException("Для запрета нужны UUID, сервер, начало, окончание, автор и причина.");
                }
                denies.add(interval(fields, protectedServers));
            } else {
                throw new IllegalArgumentException("Неизвестный ключ настройки или превышен лимит допусков.");
            }
        }

        var directory = new AccessDirectory(MAX_GRANTS);
        directory.replace(grants);
        var deniedProfiles = new AccessDirectory(MAX_GRANTS);
        deniedProfiles.replace(denies);
        return new AccessPolicy(Set.copyOf(protectedServers), directory, deniedProfiles,
                false, provider, entryServer, timeout, invitations);
    }

    private static AccessGrant interval(String[] fields, Set<String> protectedServers) {
        String server = fields[1].strip();
        if (!protectedServers.contains(server)) {
            throw new IllegalArgumentException("Правило должно указывать защищённый сервер.");
        }
        String suppliedUuid = fields[0].strip();
        UUID profile = UUID.fromString(suppliedUuid);
        if (!profile.toString().equalsIgnoreCase(suppliedUuid)) {
            throw new IllegalArgumentException("Укажите UUID в стандартной форме.");
        }
        return new AccessGrant(profile, server, Instant.parse(fields[2].strip()), Instant.parse(fields[3].strip()));
    }

    private static boolean validMetadata(String value, int limit) {
        return !value.isEmpty() && value.length() <= limit && value.codePoints().noneMatch(Character::isISOControl);
    }

    boolean permits(String server, UUID profile, Instant now) {
        return !deniedAll && (!protectedServers.contains(server)
                || (!deniedProfiles.permits(profile, server, now) && directory.permits(profile, server, now)));
    }

    boolean eligibleForInvitation(String server, UUID profile, Instant now) {
        return invitationsEnabled && !deniedAll && profile != null && protectedServers.contains(server)
                && !deniedProfiles.permits(profile, server, now);
    }

}
