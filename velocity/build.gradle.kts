// Velocity proxy version: ./gradlew :velocity:build -> velocity/build/libs/ClientGuard-Velocity.jar
plugins {
    java
}

repositories {
    mavenCentral()
    maven("https://repo.papermc.io/repository/maven-public/")
}

val shade by configurations.creating

dependencies {
    compileOnly("com.velocitypowered:velocity-api:4.3.1")
    annotationProcessor("com.velocitypowered:velocity-api:4.3.1")
    shade("com.mysql:mysql-connector-j:9.2.0")      // Velocity ships no database drivers
    compileOnly("com.mysql:mysql-connector-j:9.2.0")
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.release.set(25)   // Velocity 4 requires Java 25
}

tasks.jar {
    archiveFileName.set("ClientGuard-Velocity.jar")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(shade.map { if (it.isDirectory) it else zipTree(it) }) {
        exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/versions/**/module-info.class", "module-info.class")
    }
}
