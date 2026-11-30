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

record AccessPolicy(Set<String> protectedServers, AccessDirectory directory, boolean deniedAll, String providerId,
                    String entryServer, int revokeTimeoutSeconds) {
    static final String VELOCITY_PROVIDER = "velocity";
    private static final int DEFAULT_REVOKE_TIMEOUT = 5;
    static final AccessPolicy DENIED =
            new AccessPolicy(Set.of(), new AccessDirectory(1), true, VELOCITY_PROVIDER, "", DEFAULT_REVOKE_TIMEOUT);
    private static final AccessPolicy DISABLED =
            new AccessPolicy(Set.of(), new AccessDirectory(1), false, VELOCITY_PROVIDER, "", DEFAULT_REVOKE_TIMEOUT);
    private static final int MAX_BYTES = 256 * 1024;
    private static final int MAX_GRANTS = 2048;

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

        var grants = new ArrayList<AccessGrant>();
        for (String key : properties.stringPropertyNames()) {
            if (key.equals("enabled") || key.equals("protected-servers") || key.equals("identity-provider")
                    || key.equals("entry-server") || key.equals("revoke-timeout-seconds")) {
                continue;
            }
            if (!key.matches("grant\\.[1-9][0-9]{0,5}") || grants.size() == MAX_GRANTS) {
                throw new IllegalArgumentException("Неизвестный ключ настройки или превышен лимит допусков.");
            }

            String[] fields = properties.getProperty(key).split(",", -1);
            if (fields.length != 4 || !protectedServers.contains(fields[1].strip())) {
                throw new IllegalArgumentException("Для допуска нужны UUID, защищённый сервер, начало и окончание.");
            }
            String suppliedUuid = fields[0].strip();
            UUID profile = UUID.fromString(suppliedUuid);
            if (!profile.toString().equalsIgnoreCase(suppliedUuid)) {
                throw new IllegalArgumentException("Укажите UUID в стандартной форме.");
            }
            grants.add(new AccessGrant(profile, fields[1].strip(),
                    Instant.parse(fields[2].strip()), Instant.parse(fields[3].strip())));
        }

        var directory = new AccessDirectory(MAX_GRANTS);
        directory.replace(grants);
        return new AccessPolicy(Set.copyOf(protectedServers), directory, false, provider, entryServer, timeout);
    }

    boolean permits(String server, UUID profile, Instant now) {
        return !deniedAll && (!protectedServers.contains(server)
                || directory.permits(profile, server, now));
    }
}
