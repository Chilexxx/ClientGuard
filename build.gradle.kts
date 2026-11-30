// Build: ./gradlew build  ->  build/libs/ClientGuard.jar (also runs the tests)
// Offline / no Maven access: ./gradlew build -PpaperLibs=/path/to/paper-server/libraries
plugins {
    java
}

group = "clientguard"
version = "1.0.0"

repositories {
    mavenCentral()
    maven("https://repo.papermc.io/repository/maven-public/")
}

val paperLibs = providers.gradleProperty("paperLibs")

dependencies {
    if (paperLibs.isPresent) {
        compileOnly(fileTree(paperLibs.get()) { include("**/*.jar") })
        testImplementation(fileTree(paperLibs.get()) { include("**/*.jar") })
    } else {
        compileOnly("io.papermc.paper:paper-api:26.2.build.135-stable")
        compileOnly("io.netty:netty-buffer:4.2.15.Final")
        compileOnly("io.netty:netty-transport:4.2.15.Final")
        testImplementation("io.papermc.paper:paper-api:26.2.build.135-stable")
        testImplementation("io.netty:netty-buffer:4.2.15.Final")
        testImplementation("io.netty:netty-transport:4.2.15.Final")
    }
}


tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.release.set(21)
}

sourceSets {
    test { java.setSrcDirs(listOf("test")) }
}

tasks.jar {
    archiveFileName.set("ClientGuard.jar")
}

// The header-classifier tests are a plain main() (no test framework needed).
val classifyTest by tasks.registering(JavaExec::class) {
    group = "verification"
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("clientguard.ClassifyTest")
}
tasks.check { dependsOn(classifyTest) }

tasks.test { enabled = false }   // tests run through classifyTest
