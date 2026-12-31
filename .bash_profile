# Prompt (Bash uses PS1, not PROMPT)
PS1='$ '

# MacPorts and GNU coreutils directories
export PATH="/opt/local/bin:/opt/local/sbin:/opt/local/libexec/gnubin:$PATH"

# GPG & Java environment
export GPG_TTY=$(tty)
export GNUPGHOME="/Volumes/rsanders16-llc/keys/gnupg"
export JAVA_HOME="/Library/Java/JavaVirtualMachines/openjdk17/Contents/Home"
