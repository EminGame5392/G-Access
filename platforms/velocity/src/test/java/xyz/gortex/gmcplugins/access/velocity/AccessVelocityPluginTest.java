// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.velocity;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.event.player.ServerPostConnectEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.plugin.PluginContainer;
import com.velocitypowered.api.plugin.PluginManager;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ConnectionRequestBuilder;
import com.velocitypowered.api.proxy.ServerConnection;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.config.ProxyConfig;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.proxy.server.ServerInfo;
import com.velocitypowered.api.scheduler.Scheduler;
import com.velocitypowered.api.scheduler.ScheduledTask;
import java.time.Clock;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.Logger;
import xyz.gortex.gmcplugins.access.velocity.api.VerifiedProfileProvider;

class AccessVelocityPluginTest {
    private static final UUID PROFILE = UUID.fromString("7de52717-90b7-46db-b99e-8f1571982568");
    private static final String CONFIG = """
            enabled=true
            protected-servers=survival
            grant.1=7de52717-90b7-46db-b99e-8f1571982568,survival,2000-01-01T00:00:00Z,9999-01-01T00:00:00Z
            """;

    @TempDir
    Path folder;

    @Test
    void defaultConfigAllowsConnectionsUntilEnabled() throws Exception {
        var plugin = initialize(true);
        assertTrue(Files.readString(folder.resolve("access.properties")).contains("enabled=false"));
        assertTrue(connect(plugin, "survival", false));
    }

    @Test
    void usesFinalDestinationAndRequiresVerifiedProfile() throws Exception {
        Files.writeString(folder.resolve("access.properties"), CONFIG);
        var plugin = initialize(true);
        assertTrue(connect(plugin, "survival", true));
        assertFalse(connect(plugin, "survival", false));
        assertTrue(connect(plugin, "lobby", false));
        assertFalse(connect(initialize(false), "survival", true));

        var denied = event(false);
        denied.setResult(ServerPreConnectEvent.ServerResult.denied());
        plugin.checkAccess(denied);
        assertFalse(denied.getResult().isAllowed());
    }

    @Test
    void acceptsOnlyTheConfiguredProviderForOfflineSessions() throws Exception {
        Files.writeString(folder.resolve("access.properties"), CONFIG + "identity-provider=verified-auth\n");
        UUID offlineUuid = UUID.randomUUID();
        var unverified = event(false, offlineUuid);
        unverified.setResult(ServerPreConnectEvent.ServerResult.allowed(server("survival")));
        var authenticated = initialize(false, (VerifiedProfileProvider) session ->
                session == unverified.getPlayer() ? Optional.of(PROFILE) : Optional.empty());
        authenticated.checkAccess(unverified);
        assertTrue(unverified.getResult().isAllowed());
        assertFalse(connect(authenticated, "survival", false));

        var missing = initialize(false);
        assertFalse(connect(missing, "survival", false));
        assertTrue(connect(missing, "lobby", false));
        var failure = initialize(false, (VerifiedProfileProvider) session -> {
            throw new IllegalStateException("unavailable");
        });
        assertFalse(connect(failure, "survival", false));
        assertFalse(connect(failure, "survival", false));
    }

    @Test
    void failsClosedWhenConfigurationIsMalformed() throws Exception {
        Files.writeString(folder.resolve("access.properties"), "enabled=true\nprotected-servers=missing\n");
        var plugin = initialize(true);
        assertFalse(connect(plugin, "lobby", true));
        assertFalse(connect(plugin, "survival", true));
    }

    @Test
    void deniesExpiredGrantAndRejectsAmbiguousInputs() throws Exception {
        var policy = read(CONFIG);
        assertFalse(policy.permits("survival", PROFILE, Instant.parse("9999-01-01T00:00:00Z")));
        assertFalse(policy.permits("survival", UUID.randomUUID(), Instant.now()));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + "enabled=false\n"));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + "grant.bad=invalid\n"));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + "identity-provider=bad id\n"));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + "entry-server=survival\n"));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + "revoke-timeout-seconds=0\n"));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + "grant.2=short\n"));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + "grant.2=1-1-1-1-1,survival,now,later\n"));
        assertThrows(IllegalArgumentException.class, () -> read("x".repeat(256 * 1024 + 1)));
        assertThrows(IllegalArgumentException.class, () -> read(""));
    }

    @Test
    void deniesOverrideGrantsOnlyDuringTheirIntervalAndRejectMalformedRules() throws Exception {
        String deny = "deny.1=" + PROFILE + ",survival,2026-12-01T01:00:00Z,2026-12-01T02:00:00Z,Operator,Maintenance\n";
        var policy = read(CONFIG + deny);
        assertTrue(policy.permits("survival", PROFILE, Instant.parse("2026-12-01T00:59:59Z")));
        assertFalse(policy.permits("survival", PROFILE, Instant.parse("2026-12-01T01:00:00Z")));
        assertTrue(policy.permits("survival", PROFILE, Instant.parse("2026-12-01T02:00:00Z")));
        assertTrue(policy.permits("lobby", PROFILE, Instant.parse("2026-12-01T01:30:00Z")));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + deny + deny.replace("deny.1", "deny.2")));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + deny.replace(",Operator,", ",,")));
        assertThrows(IllegalArgumentException.class, () -> read(CONFIG + deny.replace(",survival,", ",lobby,")));
    }

    @Test
    void expiresAnActiveSessionWithoutReloadAndCancelsChecksOnShutdown() throws Exception {
        var fixture = new RevocationFixture(true);
        fixture.periodic.get().run();
        assertFalse(fixture.requested.get());
        fixture.now.set(Instant.parse("9999-01-01T00:00:00Z"));
        fixture.periodic.get().run();
        assertTrue(fixture.requested.get());
        fixture.result.completeExceptionally(new IOException("unavailable"));
        assertTrue(fixture.disconnected.get());
        fixture.plugin.shutdown(new ProxyShutdownEvent());
        assertTrue(fixture.cancelled.get());
    }

    @Test
    void reloadRetainsInvalidPolicyAndTransfersRevokedSessions() throws Exception {
        var fixture = new RevocationFixture(true);
        fixture.command("invalid", true);
        fixture.command("reload", false);
        assertTrue(fixture.scheduled.get() == null);
        Files.writeString(folder.resolve("access.properties"), CONFIG + "entry-server=survival\n");
        fixture.command("reload", true);
        fixture.command("reload", true);
        fixture.runReload();
        assertTrue(connect(fixture.plugin, "survival", true));
        assertFalse(fixture.requested.get());

        Files.writeString(folder.resolve("access.properties"), CONFIG.substring(0, CONFIG.indexOf("grant.1"))
                + "entry-server=lobby\n");
        fixture.command("reload", true);
        fixture.runReload();
        assertFalse(connect(fixture.plugin, "survival", true));
        assertTrue(fixture.requested.get());
        fixture.plugin.checkConnected(new ServerPostConnectEvent(fixture.player, fixture.survival));
        fixture.current.set(fixture.lobbyConnection);
        fixture.result.complete(fake(ConnectionRequestBuilder.Result.class, Map.of("isSuccessful", true)));
        assertFalse(fixture.disconnected.get());
    }

    @Test
    void disconnectsWhenTransferFailsOrThereIsNoEntryServer() throws Exception {
        var fixture = new RevocationFixture(true);
        Files.writeString(folder.resolve("access.properties"), CONFIG.substring(0, CONFIG.indexOf("grant.1"))
                + "entry-server=lobby\n");
        fixture.command("reload", true);
        fixture.runReload();
        assertTrue(fixture.requested.get());
        fixture.result.completeExceptionally(new IOException("unavailable"));
        assertTrue(fixture.disconnected.get());

        var withoutFallback = new RevocationFixture(false);
        Files.writeString(folder.resolve("access.properties"), CONFIG.substring(0, CONFIG.indexOf("grant.1")));
        withoutFallback.command("reload", true);
        withoutFallback.runReload();
        assertTrue(withoutFallback.disconnected.get());
        withoutFallback.plugin.shutdown(new ProxyShutdownEvent());
        withoutFallback.command("reload", true);
        assertTrue(withoutFallback.scheduled.get() == null);
    }

    @Test
    void disconnectsIfSuccessfulTransferStillLeavesPlayerOnDeniedServer() throws Exception {
        var fixture = new RevocationFixture(true);
        fixture.now.set(Instant.parse("9999-01-01T00:00:00Z"));
        fixture.periodic.get().run();
        assertTrue(fixture.requested.get());
        fixture.result.complete(fake(ConnectionRequestBuilder.Result.class, Map.of("isSuccessful", true)));
        assertTrue(fixture.disconnected.get());
    }

    @Test
    void transferFailureDoesNotDisconnectWhenAccessWasRestored() throws Exception {
        var fixture = new RevocationFixture(true);
        Files.writeString(folder.resolve("access.properties"), CONFIG.substring(0, CONFIG.indexOf("grant.1"))
                + "entry-server=lobby\n");
        fixture.command("reload", true);
        fixture.runReload();
        assertTrue(fixture.requested.get());
        Files.writeString(folder.resolve("access.properties"), CONFIG);
        fixture.command("reload", true);
        fixture.runReload();
        fixture.result.completeExceptionally(new IOException("unavailable"));
        assertFalse(fixture.disconnected.get());
    }

    @Test
    void acceptsInvitationOnlyFromVerifiedLobbyAndRevokesItsGrant() throws Exception {
        var fixture = new RevocationFixture(true, false);
        assertFalse(connect(fixture.plugin, "survival", true));
        fixture.playerCommand("invite", "survival", "60", "300", "1", PROFILE.toString());
        fixture.runReload();
        String[] result = fixture.message.get().split(" ");
        String id = result[1].substring(0, result[1].length() - 1);
        String code = result[3];
        fixture.playerCommand("redeem", code);
        fixture.runReload();
        assertFalse(connect(fixture.plugin, "survival", true));
        fixture.current.set(fixture.lobbyConnection);
        fixture.playerCommand("redeem", code);
        fixture.runReload();
        assertTrue(connect(fixture.plugin, "survival", true));
        fixture.playerCommand("redeem", code);
        fixture.runReload();
        assertTrue(fixture.message.get().contains("недоступно"));
        fixture.playerCommand("revoke", id);
        fixture.runReload();
        assertFalse(connect(fixture.plugin, "survival", true));
        assertTrue(fixture.audit.stream().anyMatch(line -> line.contains("action=issue") && line.contains(id)));
        assertTrue(fixture.audit.stream().anyMatch(line -> line.contains("action=redeem") && line.contains(id)
                && line.contains(PROFILE.toString())));
        assertTrue(fixture.audit.stream().anyMatch(line -> line.contains("action=revoke") && line.contains(id)));
        assertFalse(fixture.audit.stream().anyMatch(line -> line.contains(code)));
    }

    @Test
    void refusesToEnableInvitationsWhenProxyLogsCommands() throws Exception {
        var fixture = new RevocationFixture(true, true);
        fixture.playerCommand("redeem", "secret");
        assertTrue(fixture.scheduled.get() == null);
        assertFalse(connect(fixture.plugin, "lobby", true));
    }

    public interface CommandLogConfig extends ProxyConfig {
        boolean isLogCommandExecutions();
    }

    private final class RevocationFixture {
        final RegisteredServer survival = server("survival");
        final RegisteredServer lobby = server("lobby");
        final ServerConnection lobbyConnection = fake(ServerConnection.class, Map.of("getServerInfo", lobby.getServerInfo()));
        final AtomicReference<ServerConnection> current = new AtomicReference<>(
                fake(ServerConnection.class, Map.of("getServerInfo", survival.getServerInfo())));
        final AtomicReference<SimpleCommand> command = new AtomicReference<>();
        final AtomicReference<Runnable> scheduled = new AtomicReference<>();
        final AtomicReference<Runnable> periodic = new AtomicReference<>();
        final AtomicBoolean cancelled = new AtomicBoolean();
        final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        final AtomicBoolean disconnected = new AtomicBoolean();
        final AtomicBoolean requested = new AtomicBoolean();
        final AtomicReference<String> message = new AtomicReference<>();
        final List<String> audit = new ArrayList<>();
        final CompletableFuture<ConnectionRequestBuilder.Result> result = new CompletableFuture<>();
        final Player player = Player.class.cast(Proxy.newProxyInstance(Player.class.getClassLoader(),
                new Class<?>[] {Player.class}, (instance, method, args) -> switch (method.getName()) {
                    case "getCurrentServer" -> Optional.of(current.get());
                    case "getUniqueId" -> PROFILE;
                    case "isOnlineMode", "isActive", "hasPermission" -> true;
                    case "sendMessage" -> {
                        message.set(((net.kyori.adventure.text.TextComponent) args[0]).content());
                        yield null;
                    }
                    case "hashCode" -> System.identityHashCode(instance);
                    case "equals" -> instance == args[0];
                    case "disconnect" -> {
                        disconnected.set(true);
                        yield null;
                    }
                    case "createConnectionRequest" -> {
                        requested.set(true);
                        yield fake(ConnectionRequestBuilder.class, Map.of("connect", result));
                    }
                    default -> null;
                }));
        final AccessVelocityPlugin plugin;

        RevocationFixture(boolean available) throws IOException {
            this(available, null);
        }

        RevocationFixture(boolean available, Boolean logCommands) throws IOException {
            String configuration = logCommands == null ? CONFIG : CONFIG.substring(0, CONFIG.indexOf("grant.1"))
                    + "invitations-enabled=true\n";
            Files.writeString(folder.resolve("access.properties"), configuration + "entry-server=lobby\n");
            Scheduler scheduler = scheduler(scheduled, periodic, cancelled);
            ProxyConfig config = logCommands == null ? onlineConfig(true) : fake(CommandLogConfig.class,
                    Map.of("isOnlineMode", true, "isLogCommandExecutions", logCommands,
                            "getServers", onlineConfig(true).getServers()));
            ProxyServer proxy = fake(ProxyServer.class, Map.of("getConfiguration", config,
                    "getAllPlayers", List.of(player), "getCommandManager", commands(command), "getScheduler", scheduler,
                    "getServer", available ? Optional.of(lobby) : Optional.empty()));
            Clock clock = new Clock() {
                @Override public ZoneId getZone() { return ZoneOffset.UTC; }
                @Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant(), zone); }
                @Override public Instant instant() { return now.get(); }
            };
            Logger logger = Logger.class.cast(Proxy.newProxyInstance(Logger.class.getClassLoader(),
                    new Class<?>[] {Logger.class}, (instance, method, args) -> {
                        if ("info".equals(method.getName())) {
                            audit.add(Arrays.deepToString(args));
                        }
                        return null;
                    }));
            plugin = new AccessVelocityPlugin(proxy, logger, folder, clock);
            plugin.initialize(new ProxyInitializeEvent());
        }

        void command(String value, boolean allowed) {
            var source = fake(CommandSource.class, Map.of("hasPermission", allowed));
            command.get().execute(fake(SimpleCommand.Invocation.class,
                    Map.of("source", source, "arguments", new String[] {value})));
        }

        void playerCommand(String... value) {
            command.get().execute(fake(SimpleCommand.Invocation.class,
                    Map.of("source", player, "arguments", value)));
        }

        void runReload() {
            scheduled.getAndSet(null).run();
        }
    }

    private static Scheduler scheduler(AtomicReference<Runnable> once, AtomicReference<Runnable> periodic,
                                       AtomicBoolean cancelled) {
        ScheduledTask task = ScheduledTask.class.cast(Proxy.newProxyInstance(ScheduledTask.class.getClassLoader(),
                new Class<?>[] {ScheduledTask.class}, (instance, method, args) -> {
                    if ("cancel".equals(method.getName())) {
                        cancelled.set(true);
                    }
                    return null;
                }));
        return Scheduler.class.cast(Proxy.newProxyInstance(Scheduler.class.getClassLoader(),
                new Class<?>[] {Scheduler.class}, (instance, method, args) -> {
                    Runnable action = (Runnable) args[1];
                    return Proxy.newProxyInstance(Scheduler.TaskBuilder.class.getClassLoader(),
                            new Class<?>[] {Scheduler.TaskBuilder.class}, (builder, operation, parameters) -> {
                                if ("repeat".equals(operation.getName())) {
                                    periodic.set(action);
                                    return builder;
                                }
                                if (periodic.get() != action) {
                                    once.set(action);
                                }
                                return task;
                            });
                }));
    }

    private static AccessPolicy read(String configuration) throws Exception {
        return AccessPolicy.read(new ByteArrayInputStream(configuration.getBytes(StandardCharsets.UTF_8)),
                Set.of("lobby", "survival"));
    }

    private AccessVelocityPlugin initialize(boolean online) {
        return initialize(online, null);
    }

    private AccessVelocityPlugin initialize(boolean online, Object provider) {
        ProxyConfig config = onlineConfig(online);
        var container = fake(PluginContainer.class, Map.of("getInstance", Optional.ofNullable(provider)));
        var manager = fake(PluginManager.class, Map.of("getPlugin",
                provider == null ? Optional.empty() : Optional.of(container)));
        ProxyServer proxy = fake(ProxyServer.class, Map.of("getConfiguration", config, "getPluginManager", manager,
                "getCommandManager", commands(new AtomicReference<>()), "getScheduler",
                scheduler(new AtomicReference<>(), new AtomicReference<>(), new AtomicBoolean())));
        var plugin = new AccessVelocityPlugin(proxy, fake(Logger.class, Map.of()), folder);
        plugin.initialize(new ProxyInitializeEvent());
        return plugin;
    }

    private static ProxyConfig onlineConfig(boolean online) {
        return fake(ProxyConfig.class, Map.of("isOnlineMode", online, "getServers",
                Map.of("lobby", "127.0.0.1:25566", "survival", "127.0.0.1:25567")));
    }

    private static CommandManager commands(AtomicReference<SimpleCommand> command) {
        var meta = fake(CommandMeta.class, Map.of());
        var builder = CommandMeta.Builder.class.cast(Proxy.newProxyInstance(CommandMeta.Builder.class.getClassLoader(),
                new Class<?>[] {CommandMeta.Builder.class}, (instance, method, args) ->
                        "build".equals(method.getName()) ? meta : instance));
        return CommandManager.class.cast(Proxy.newProxyInstance(CommandManager.class.getClassLoader(),
                new Class<?>[] {CommandManager.class}, (instance, method, args) -> {
                    if ("metaBuilder".equals(method.getName())) {
                        return builder;
                    }
                    command.set((SimpleCommand) args[1]);
                    return null;
                }));
    }

    private static boolean connect(AccessVelocityPlugin plugin, String server, boolean verified) {
        var event = event(verified);
        event.setResult(ServerPreConnectEvent.ServerResult.allowed(server(server)));
        plugin.checkAccess(event);
        return event.getResult().isAllowed();
    }

    private static ServerPreConnectEvent event(boolean verified) {
        return event(verified, PROFILE);
    }

    private static ServerPreConnectEvent event(boolean verified, UUID uuid) {
        Player player = fake(Player.class, Map.of("isOnlineMode", verified, "getUniqueId", uuid,
                "getCurrentServer", Optional.empty()));
        return new ServerPreConnectEvent(player, server("lobby"));
    }

    private static RegisteredServer server(String name) {
        var info = new ServerInfo(name, InetSocketAddress.createUnresolved("localhost", 25565));
        return fake(RegisteredServer.class, Map.of("getServerInfo", info));
    }

    private static <T> T fake(Class<T> type, Map<String, Object> responses) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (instance, method, args) -> responses.get(method.getName())));
    }
}
