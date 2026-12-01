// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.velocity;

import com.google.inject.Inject;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.player.ServerPostConnectEvent;
import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.PluginContainer;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.ServerConnection;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.scheduler.ScheduledTask;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.DateTimeException;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import net.kyori.adventure.text.Component;
import org.slf4j.Logger;
import xyz.gortex.gmcplugins.access.velocity.api.VerifiedProfileProvider;

public final class AccessVelocityPlugin {
    private final ProxyServer proxy;
    private final Logger logger;
    private final Path dataDirectory;
    private final Clock clock;
    private final AtomicBoolean providerFailureLogged = new AtomicBoolean();
    private final AtomicBoolean reloading = new AtomicBoolean();
    private final Set<Player> transfers = ConcurrentHashMap.newKeySet();
    private ScheduledTask sessionChecks;
    private volatile boolean stopping;
    private volatile ActiveAccess active = new ActiveAccess(AccessPolicy.DENIED, player -> Optional.empty());

    @Inject
    public AccessVelocityPlugin(ProxyServer proxy, Logger logger, @DataDirectory Path dataDirectory) {
        this(proxy, logger, dataDirectory, Clock.systemUTC());
    }

    AccessVelocityPlugin(ProxyServer proxy, Logger logger, Path dataDirectory, Clock clock) {
        this.proxy = proxy;
        this.logger = logger;
        this.dataDirectory = dataDirectory;
        this.clock = clock;
    }

    @Subscribe
    public void initialize(ProxyInitializeEvent event) {
        try {
            Files.createDirectories(dataDirectory);
            Path config = dataDirectory.resolve("access.properties");
            if (Files.notExists(config)) {
                try (InputStream defaults = Objects.requireNonNull(getClass().getResourceAsStream("/access.properties"))) {
                    Files.copy(defaults, config);
                }
            }

            active = readConfiguration(config);
            AccessPolicy policy = active.policy();
            if (policy.protectedServers().isEmpty()) {
                logger.info("G-Access: ограничения выключены.");
            } else if (AccessPolicy.VELOCITY_PROVIDER.equals(policy.providerId())
                    && !proxy.getConfiguration().isOnlineMode()) {
                logger.warn("G-Access: в offline-mode защищённые серверы закрыты для всех.");
            } else {
                logger.info("G-Access: проверка допуска включена для {} серверов.", policy.protectedServers().size());
            }
        } catch (IOException | RuntimeException failure) {
            active = new ActiveAccess(AccessPolicy.DENIED, player -> Optional.empty());
            logger.error("G-Access: конфигурация не загружена ({}). Переходы на все серверы закрыты.",
                    failure.getClass().getSimpleName());
        }
        sessionChecks = proxy.getScheduler().buildTask(this, this::checkSessions)
                .repeat(1, TimeUnit.SECONDS).schedule();
        var commands = proxy.getCommandManager();
        commands.register(commands.metaBuilder("gaccess").plugin(this).build(), new SimpleCommand() {
            @Override
            public boolean hasPermission(Invocation invocation) {
                return invocation.source().hasPermission("gaccess.admin");
            }

            @Override
            public void execute(Invocation invocation) {
                var source = invocation.source();
                if (!hasPermission(invocation)) {
                    return;
                }
                if (invocation.arguments().length != 1 || !"reload".equalsIgnoreCase(invocation.arguments()[0])) {
                    source.sendMessage(Component.text("/gaccess reload"));
                    return;
                }
                if (stopping || !reloading.compareAndSet(false, true)) {
                    source.sendMessage(Component.text("G-Access: обновление сейчас недоступно."));
                    return;
                }
                try {
                    proxy.getScheduler().buildTask(AccessVelocityPlugin.this, () -> {
                        boolean applied = reload();
                        source.sendMessage(Component.text(applied
                                ? "G-Access: допуски обновлены."
                                : "G-Access: конфигурация не применена."));
                    }).schedule();
                } catch (RuntimeException failure) {
                    reloading.set(false);
                    source.sendMessage(Component.text("G-Access: обновление сейчас недоступно."));
                }
            }
        });
    }

    private ActiveAccess readConfiguration(Path config) throws IOException {
        try (InputStream input = Files.newInputStream(config)) {
            AccessPolicy policy = AccessPolicy.read(input, proxy.getConfiguration().getServers().keySet());
            return new ActiveAccess(policy, resolveProvider(policy));
        }
    }

    private boolean reload() {
        ActiveAccess next;
        try {
            try {
                next = readConfiguration(dataDirectory.resolve("access.properties"));
            } catch (IOException | IllegalArgumentException | DateTimeException failure) {
                logger.warn("G-Access: некорректная конфигурация, прежние допуски сохранены.");
                return false;
            }
            if (stopping) {
                return false;
            }
            active = next;
            checkSessions();
            return true;
        } finally {
            reloading.set(false);
        }
    }

    @Subscribe
    public void shutdown(ProxyShutdownEvent event) {
        stopping = true;
        if (sessionChecks != null) {
            sessionChecks.cancel();
        }
    }

    private void checkSessions() {
        AccessPolicy policy = active.policy();
        if (!stopping && (policy.deniedAll() || !policy.protectedServers().isEmpty())) {
            proxy.getAllPlayers().forEach(this::checkSession);
        }
    }

    private VerifiedProfileProvider resolveProvider(AccessPolicy policy) {
        if (AccessPolicy.VELOCITY_PROVIDER.equals(policy.providerId())) {
            return player -> proxy.getConfiguration().isOnlineMode() && player.isOnlineMode()
                    ? Optional.of(player.getUniqueId()) : Optional.empty();
        }
        return proxy.getPluginManager().getPlugin(policy.providerId())
                .flatMap(PluginContainer::getInstance)
                .filter(VerifiedProfileProvider.class::isInstance)
                .map(VerifiedProfileProvider.class::cast)
                .orElseGet(() -> {
                    logger.warn("G-Access: источник профиля недоступен. Защищённые серверы закрыты.");
                    return player -> Optional.empty();
                });
    }

    @Subscribe(priority = Short.MIN_VALUE)
    public void checkAccess(ServerPreConnectEvent event) {
        var destination = event.getResult().getServer();
        if (destination.isPresent()) {
            String server = destination.get().getServerInfo().getName();
            if (!permits(active, server, event.getPlayer())) {
                event.setResult(ServerPreConnectEvent.ServerResult.denied());
            }
        }
    }

    @Subscribe
    public void checkConnected(ServerPostConnectEvent event) {
        checkSession(event.getPlayer());
    }

    private boolean permits(ActiveAccess snapshot, String server, Player player) {
        UUID verified = snapshot.policy().protectedServers().contains(server)
                ? verifiedProfile(snapshot.provider(), player) : null;
        return snapshot.policy().permits(server, verified, clock.instant());
    }

    private boolean denied(ActiveAccess snapshot, Player player) {
        return player.getCurrentServer().map(ServerConnection::getServerInfo)
                .filter(server -> !permits(snapshot, server.getName(), player)).isPresent();
    }

    private void checkSession(Player player) {
        ActiveAccess snapshot = active;
        if (stopping || !transfers.add(player)) {
            return;
        }
        if (!denied(snapshot, player)) {
            transfers.remove(player);
            return;
        }
        var entry = snapshot.policy().entryServer();
        try {
            var fallback = entry.isEmpty() ? Optional.<RegisteredServer>empty()
                    : proxy.getServer(entry);
            if (fallback.isPresent()) {
                player.createConnectionRequest(fallback.get()).connect()
                        .orTimeout(snapshot.policy().revokeTimeoutSeconds(), TimeUnit.SECONDS)
                        .whenComplete((result, failure) ->
                                finishTransfer(player, snapshot,
                                        failure == null && result != null && result.isSuccessful()));
                return;
            }
        } catch (RuntimeException failure) {
            logger.warn("G-Access: не удалось начать переход на сервер входа.");
        }
        finishTransfer(player, snapshot, false);
    }

    private void finishTransfer(Player player, ActiveAccess attemptedPolicy, boolean moved) {
        ActiveAccess current = active;
        try {
            if (!stopping && (!moved || current != attemptedPolicy) && denied(current, player)) {
                player.disconnect(Component.text("Допуск к серверу отозван."));
            }
        } finally {
            transfers.remove(player);
        }
    }

    private UUID verifiedProfile(VerifiedProfileProvider provider, Player player) {
        try {
            return provider.verifiedProfile(player).orElse(null);
        } catch (RuntimeException failed) {
            if (providerFailureLogged.compareAndSet(false, true)) {
                logger.warn("G-Access: ошибка проверки профиля. Затронутый переход закрыт.");
            }
            return null;
        }
    }

    private record ActiveAccess(AccessPolicy policy, VerifiedProfileProvider provider) {}
}
