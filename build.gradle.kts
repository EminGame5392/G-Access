// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

plugins { base }

allprojects {
    group = "xyz.gortex.gmcplugins.access"
    version = "1.0.0-SNAPSHOT"
    dependencyLocking { lockAllConfigurations() }
}

tasks.named("check") {
    dependsOn(":common:check")
    if (project.findProject(":platforms:velocity") != null) {
        dependsOn(":platforms:velocity:check")
    }
}
