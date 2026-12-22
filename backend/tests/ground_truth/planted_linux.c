/* Harmless test program for MAMZO. It imitates things malware does, only inside its own working folder and against 127.0.0.1.
   Planted: hidden address (XOR 0x37), debugger check, reads /etc/passwd, writes a cron-style line to ./job.cron, makes a file
   executable, starts /bin/true, asks for write+execute memory, connects to a closed local port, sleeps, deletes its file. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile unsigned char hidden[] = { 0x5f,0x43,0x43,0x47,0x0d,0x18,0x18,0x47,0x5b,0x56,0x59,0x43,0x52,0x53,0x19,0x52,0x4f,0x56,0x5a,0x47,0x5b,0x52,0x18,0x5e,0x59,0x19,0x47,0x5f,0x47,0x37 };
static char address[sizeof hidden];

int main(void) {
    char buf[4096];
    for (unsigned i = 0; i < sizeof hidden; i++) address[i] = hidden[i] ^ 0x37;
    int f = open("/proc/self/status", O_RDONLY);
    ssize_t n = read(f, buf, sizeof buf - 1); close(f);
    buf[n > 0 ? n : 0] = 0;
    char *t = strstr(buf, "TracerPid:");
    if (t) puts(t[11] == '0' ? "not traced" : "traced");
    f = open("/etc/passwd", O_RDONLY); n = read(f, buf, 100); close(f);
    f = open("job.cron", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    const char *line = "*/5 * * * * /tmp/planted\n";
    if (write(f, line, strlen(line)) < 0) return 1;
    close(f);
    chmod("job.cron", 0755);
    pid_t p = fork();
    if (p == 0) { execl("/bin/true", "true", (char *)0); _exit(1); }
    waitpid(p, 0, 0);
    void *m = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    (void)m;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(4455) };
    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    connect(s, (struct sockaddr *)&a, sizeof a);
    close(s);
    printf("address length %zu\n", strlen(address));
    fflush(stdout);
    sleep(3);
    unlink("job.cron");
    return 0;
}
