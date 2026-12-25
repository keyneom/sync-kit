# Sourced by the check scripts. The Android build's Gradle version cannot run on
# the newest Java releases, so prefer Java 17 where a known one is installed.
# GitHub's runners set JAVA_HOME to a newer default and list Java 17 separately.
if [ -n "${JAVA_HOME_17_X64:-}" ]; then
  export JAVA_HOME="$JAVA_HOME_17_X64"
  export PATH="$JAVA_HOME/bin:$PATH"
elif [ -z "${JAVA_HOME:-}" ] && \
  [ -d /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home ]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home
  export PATH="$JAVA_HOME/bin:$PATH"
fi
