// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

package xyz.gortex.gmcplugins.access.velocity.api;

import com.velocitypowered.api.proxy.Player;
import java.util.Optional;
import java.util.UUID;

/** Возвращает UUID подтверждённого аккаунта для текущей сессии на прокси. */
@FunctionalInterface
public interface VerifiedProfileProvider {
    /**
     * Читает готовый результат аутентификации из памяти.
     * Реализация привязывает результат к данной сессии, удаляет его при выходе
     * и возвращает пустой ответ до подтверждения, после отзыва или истечения сессии.
     * Метод может вызываться параллельно и должен обходиться без ожидания I/O.
     *
     * @param session текущая сессия Velocity
     * @return UUID аккаунта, подтверждённого доверенным источником
     */
    Optional<UUID> verifiedProfile(Player session);
}
