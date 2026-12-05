#import <Foundation/Foundation.h>

// Checks the actual kernel socket each time, including when reusing a PID hint.
BOOL CEHasExclusiveListener(pid_t pid, uint16_t port);
BOOL CEIsExpectedGate(pid_t pid, uid_t owner, NSString *hostID, NSString *team, NSString *legacyScript);
BOOL CETrustedGateListening(uid_t owner, NSString *hostID, NSString *team, NSString *legacyScript);
BOOL CEIsDiagnosticClient(NSData *token, uid_t owner, NSString *hostID, NSString *team);
