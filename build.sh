#!/bin/bash
# build.sh - builds build/ClientGuard.jar and runs the header-classifier tests.
#
#   PAPER_LIBS=/path/to/paper-server/libraries ./build.sh
#
# PAPER_LIBS is the "libraries" folder of a Paper 26.2 server that has been started once (it holds paper-api,
# adventure and netty). Needs a JDK 21+ (javac, jar, java) on PATH or in JAVA_HOME.
set -e
cd "$(dirname "$0")"
LIBS=${PAPER_LIBS:-../axserver/libraries}
[ -d "$LIBS" ] || { echo "Set PAPER_LIBS to a Paper 26.2 server's libraries folder"; exit 1; }
BIN=${JAVA_HOME:+$JAVA_HOME/bin/}
SEP=":"; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SEP=";";; esac
CP="$(find "$LIBS" -name '*.jar' | tr '\n' "$SEP")"
rm -rf build && mkdir -p build/classes build/test
"${BIN}javac" --release 21 -nowarn -d build/classes -cp "$CP" $(find src/main/java -name '*.java')
cp src/main/resources/* build/classes/
(cd build/classes && "${BIN}jar" cf ../ClientGuard.jar .)
"${BIN}javac" -nowarn -d build/test -cp "build/classes${SEP}${CP}" test/clientguard/ClassifyTest.java
"${BIN}java" -cp "build/test${SEP}build/classes${SEP}${CP}" clientguard.ClassifyTest
echo "built: build/ClientGuard.jar"
