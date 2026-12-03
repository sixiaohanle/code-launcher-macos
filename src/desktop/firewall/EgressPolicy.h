#import <Foundation/Foundation.h>
#import <sys/socket.h>

BOOL CEClaudeIdentifier(NSString *identifier);
BOOL CEClaudePath(NSString *path, NSArray<NSString *> *roots);
BOOL CEPermitDestination(NSString *address, NSString *port, int family, int type, int proto);
BOOL CEManagedFlow(NSData *sourceApp, NSData *sourceProcess, uid_t owner, NSArray<NSString *> *roots);
BOOL CEPermitGateClient(BOOL managed, BOOL trustedListener);
BOOL CEIsAppleDeviceControl(NSData *sourceProcess, uid_t owner);
BOOL CEDeviceSocketCandidate(NSString *address, NSString *port, int family, int type, int proto);
BOOL CEDeviceEndpointListed(NSString *address, NSString *port, NSData *snapshot, NSArray<NSNumber *> **verified, NSString **reason);
BOOL CEShouldRecordDeviceDecision(NSCache<NSNumber *, NSDictionary *> *recent, uint16_t port,
                                  BOOL allowed, NSString *reason, NSArray<NSNumber *> *verifiedPorts, uint64_t now);
