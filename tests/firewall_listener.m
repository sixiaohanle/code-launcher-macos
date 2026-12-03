#import <Foundation/Foundation.h>
#import <netinet/in.h>
#import "GateListener.h"

static void require(BOOL value, NSString *label) {
    if (!value) { NSLog(@"FAILED: %@", label); exit(1); }
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc == 3) {
            pid_t child = atoi(argv[1]); uint16_t port = (uint16_t)atoi(argv[2]);
            require(CEHasExclusiveListener(child, port), @"fixture owns exclusive local TCP listener");
            require(!CEIsExpectedGate(child, getuid(), @"test.invalid", @"test"), @"different signed app");
            return 0;
        }
        for (int sharing = 0; sharing <= 1; sharing++) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            require(fd >= 0, @"test socket");
            require(!setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &sharing, sizeof(sharing)), @"sharing setting");
            struct sockaddr_in local = {.sin_len = sizeof(local), .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
            require(!bind(fd, (struct sockaddr *)&local, sizeof(local)), @"ephemeral loopback port");
            socklen_t length = sizeof(local);
            require(!getsockname(fd, (struct sockaddr *)&local, &length), @"bound port");
            uint16_t port = ntohs(local.sin_port);
            require(!CEHasExclusiveListener(getpid(), port), @"bound but not listening");
            require(!listen(fd, 1), @"listen");
            require(CEHasExclusiveListener(getpid(), port) == !sharing, @"exclusive listening socket only");
            close(fd);
            require(!CEHasExclusiveListener(getpid(), port), @"closed gate");
        }
    }
}
