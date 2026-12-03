#import <Foundation/Foundation.h>
#import <sys/socket.h>

BOOL CEClaudeIdentifier(NSString *identifier);
BOOL CEClaudePath(NSString *path, NSArray<NSString *> *roots);
BOOL CEPermitDestination(NSString *address, NSString *port, int family, int type, int proto);
BOOL CEManagedFlow(NSData *sourceApp, NSData *sourceProcess, uid_t owner, NSArray<NSString *> *roots);
BOOL CEPermitGateClient(BOOL managed, BOOL trustedListener);
