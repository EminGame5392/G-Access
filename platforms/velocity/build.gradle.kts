// Copyright (c) 2026 gortex — https://gortex.xyz — https://gortex.xyz/gmcplugins
// SPDX-License-Identifier: GPL-3.0-only
// gortex | https://g-world.fun

import java.security.MessageDigest
import java.util.HexFormat

plugins { id("gmc.java-library-conventions") }

java {
    toolchain.languageVersion = JavaLanguageVersion.of(26)
}

base { archivesName = "G-Access" }

val velocityJar = file(providers.gradleProperty("velocityJar").get())
val expectedSha256 = "0844bcabdcdb4f5b875906fd4c3365bc1bb76918e42bc595ed88ad195258dd75"

val verifyVelocityJar = tasks.register("verifyVelocityJar") {
    inputs.file(velocityJar)
    doLast {
        val digest = MessageDigest.getInstance("SHA-256")
        velocityJar.inputStream().buffered().use { stream ->
            val buffer = ByteArray(64 * 1024)
            var read = stream.read(buffer)
            while (read != -1) {
                digest.update(buffer, 0, read)
                read = stream.read(buffer)
            }
        }
        check(HexFormat.of().formatHex(digest.digest()) == expectedSha256) {
            "Нужен проверенный JAR Velocity 4.3.1-45"
        }
    }
}

dependencies {
    compileOnly(files(velocityJar))
    testImplementation(files(velocityJar))
    implementation(project(":common"))
}

tasks.withType<JavaCompile>().configureEach {
    dependsOn(verifyVelocityJar)
    options.encoding = "UTF-8"
}

tasks.processResources {
    val pluginVersion = project.version.toString()
    inputs.property("pluginVersion", pluginVersion)
    filesMatching("velocity-plugin.json") {
        expand("pluginVersion" to pluginVersion)
    }
}

tasks.jar {
    archiveClassifier = "velocity"
    duplicatesStrategy = DuplicatesStrategy.FAIL
    from(rootProject.file("LICENSE")) { into("META-INF") }
    val runtime = configurations.runtimeClasspath
    dependsOn(runtime)
    from({ runtime.get().map { zipTree(it) } }) {
        include("xyz/gortex/gmcplugins/access/**")
    }
}
