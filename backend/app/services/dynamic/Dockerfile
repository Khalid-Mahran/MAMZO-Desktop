# The box a sample runs in. MAMZO starts it with no network, no folder of the computer, a read-only disk, no privileges and tight limits.
# Building it needs the internet once. Running it never does.
ARG BASE=python:3.12-slim-bookworm
FROM ${BASE}
RUN command -v strace >/dev/null || (apt-get update && apt-get install -y --no-install-recommends strace && rm -rf /var/lib/apt/lists/*)
RUN PIP_BREAK_SYSTEM_PACKAGES=1 pip install --no-cache-dir "speakeasy-emulator==2.2.0" "unicorn==2.1.4" "capstone==5.0.9" "pefile==2024.8.26"
COPY guest.py /opt/guest.py
# The rights of the file on the user's disk come along with COPY; the sandbox user must be able to read it whatever they were.
RUN chmod 0444 /opt/guest.py && chmod 0755 /opt
# Execute-only: the kernel then hides strace's open files from the sample, which has the same user id and could otherwise write into the recording.
RUN chmod 0111 "$(readlink -f "$(command -v strace)")"
USER 65534:65534
WORKDIR /work
ENTRYPOINT ["python3", "-I", "/opt/guest.py"]
