// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.velocity;

import com.google.inject.Inject;
import com.velocitypowered.api.command.CommandSource;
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
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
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
    private volatile InvitationStore invitations;
    private final Map<UUID, Long> lastAttempt = new HashMap<>();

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
            loadInvitations(active.policy());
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
            public void execute(Invocation invocation) {
                var source = invocation.source();
                String[] args = invocation.arguments();
                if (args.length > 0 && ("redeem".equalsIgnoreCase(args[0]) || "invite".equalsIgnoreCase(args[0])
                        || "revoke".equalsIgnoreCase(args[0]))) {
                    invitationCommand(source, args);
                    return;
                }
                if (!source.hasPermission("gaccess.admin")) {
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
                        logger.info("G-Access audit action=reload actor={} applied={}", actor(source), applied);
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

    private void loadInvitations(AccessPolicy policy) throws IOException {
        if (!policy.invitationsEnabled() || invitations != null) {
            return;
        }
        try {
            Object config = proxy.getConfiguration();
            if (!Boolean.FALSE.equals(config.getClass().getMethod("isLogCommandExecutions").invoke(config))) {
                throw new IOException("Отключите log-command-executions для команд с кодами приглашений.");
            }
        } catch (ReflectiveOperationException unknown) {
            throw new IOException("Не удалось подтвердить, что Velocity не журналирует команды.", unknown);
        }
        invitations = new InvitationStore(dataDirectory.resolve("invitations.tsv"));
    }

    private void invitationCommand(CommandSource source, String[] args) {
        if (!active.policy().invitationsEnabled() || invitations == null || stopping) {
            return;
        }
        boolean redeem = "redeem".equalsIgnoreCase(args[0]);
        if (redeem ? !(source instanceof Player) || args.length != 2
                : !source.hasPermission("gaccess.invite")) {
            return;
        }
        if (!reloading.compareAndSet(false, true)) {
            source.sendMessage(Component.text("G-Access: повторите попытку позже."));
            return;
        }
        try {
            proxy.getScheduler().buildTask(this, () -> {
                try {
                    if (!stopping) {
                        processInvitation(source, args, redeem);
                    }
                } catch (IOException failure) {
                    logger.warn("G-Access: запись приглашения не подтверждена.");
                    source.sendMessage(Component.text("Хранилище приглашений недоступно."));
                } catch (IllegalArgumentException failure) {
                    source.sendMessage(Component.text("Некорректные параметры приглашения."));
                } finally {
                    reloading.set(false);
                }
            }).schedule();
        } catch (RuntimeException failure) {
            reloading.set(false);
            source.sendMessage(Component.text("G-Access: повторите попытку позже."));
        }
    }

    private void processInvitation(CommandSource source, String[] args, boolean redeem) throws IOException {
        ActiveAccess rules = active;
        Instant now = clock.instant();
        if (redeem) {
            Player player = (Player) source;
            boolean inLobby = player.isActive() && player.getCurrentServer().map(connection ->
                    connection.getServerInfo().getName().equals(rules.policy().entryServer())).orElse(false);
            UUID profile = inLobby ? verifiedProfile(rules.provider(), player) : null;
            var receipt = profile != null && canAttempt(profile)
                    ? invitations.redeem(args[1], profile, now.getEpochSecond(),
                            server -> rules.policy().eligibleForInvitation(server, profile, now))
                    : Optional.<InvitationStore.Redemption>empty();
            receipt.ifPresent(result -> logger.info("G-Access audit action=redeem profile={} invite={} server={}",
                    profile, result.id(), result.server()));
            source.sendMessage(Component.text(receipt.isPresent() ? "Приглашение принято." : "Приглашение недоступно."));
        } else if ("revoke".equalsIgnoreCase(args[0]) && args.length == 2) {
            UUID id = UUID.fromString(args[1]);
            boolean removed = invitations.revoke(id, now.getEpochSecond());
            logger.info("G-Access audit action=revoke actor={} invite={} applied={}", actor(source), id, removed);
            source.sendMessage(Component.text(removed ? "Приглашение отозвано." : "Приглашение не найдено."));
            if (removed) {
                checkSessions();
            }
        } else if ("invite".equalsIgnoreCase(args[0]) && source instanceof Player
                && (args.length == 5 || args.length == 6) && rules.policy().protectedServers().contains(args[1])) {
            var issued = invitations.issue(args[1], Long.parseLong(args[2]), Long.parseLong(args[3]),
                    Integer.parseInt(args[4]), args.length == 6 ? UUID.fromString(args[5]) : null,
                    now.getEpochSecond());
            logger.info("G-Access audit action=issue actor={} invite={} server={}", actor(source), issued.id(), args[1]);
            source.sendMessage(Component.text("ID: " + issued.id() + ". Код: " + issued.code()));
        } else {
            source.sendMessage(Component.text("/gaccess invite <сервер> <срок-кода> <срок-допуска> <число> [UUID]"));
        }
    }

    private static String actor(CommandSource source) {
        return source instanceof Player player ? player.getUniqueId().toString() : "non-player";
    }

    private boolean canAttempt(UUID profile) {
        long now = System.nanoTime();
        Long previous = lastAttempt.get(profile);
        if (previous != null && now - previous < TimeUnit.SECONDS.toNanos(2)) {
            return false;
        }
        if (lastAttempt.size() >= 4096) {
            lastAttempt.values().removeIf(t -> now - t >= TimeUnit.SECONDS.toNanos(2));
            if (lastAttempt.size() >= 4096) {
                return false;
            }
        }
        lastAttempt.put(profile, now);
        return true;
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
                loadInvitations(next.policy());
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
        Instant now = clock.instant();
        InvitationStore store = invitations;
        return snapshot.policy().permits(server, verified, now)
                || (store != null && snapshot.policy().eligibleForInvitation(server, verified, now)
                    && store.permits(verified, server, now.getEpochSecond()));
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
            var fallback = entry.isEmpty() ? Optional.<RegisteredServer>empty() : proxy.getServer(entry);
            if (fallback.isPresent()) {
                player.createConnectionRequest(fallback.get()).connect()
                        .orTimeout(snapshot.policy().revokeTimeoutSeconds(), TimeUnit.SECONDS)
                        .whenComplete((result, failure) -> finishTransfer(player));
                return;
            }
        } catch (RuntimeException failure) {
            logger.warn("G-Access: не удалось начать переход на сервер входа.");
        }
        finishTransfer(player);
    }

    private void finishTransfer(Player player) {
        ActiveAccess current = active;
        try {
            if (!stopping && denied(current, player)) {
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
