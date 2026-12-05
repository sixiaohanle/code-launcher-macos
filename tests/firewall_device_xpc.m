#import <Foundation/Foundation.h>
#import "DeviceFlowResolver.h"

// Only the test factory crosses the build boundary here. The signatures used
// on the XPC wire come from the two real protocol declarations.
@interface CEDeviceXPCTestHost : NSObject
+ (NSXPCConnection *)connectToEndpoint:(NSXPCListenerEndpoint *)endpoint completion:(void (^)(BOOL))completion;
@end

@interface CEDeviceXPCTestFilter : NSObject <NSXPCListenerDelegate, CEDeviceRegistration>
@property (strong) NSXPCConnection *connection;
@end

@implementation CEDeviceXPCTestFilter
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)connection {
    self.connection = connection;
    connection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(CEDeviceRegistration)];
    connection.exportedObject = self;
    connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(CEDeviceResolving)];
    [connection resume];
    return YES;
}

- (void)registerDeviceResolverWithReply:(void (^)(BOOL accepted))reply {
    id<CEDeviceResolving> host = [NSXPCConnection.currentConnection remoteObjectProxyWithErrorHandler:^(NSError *error) {
        NSLog(@"XPC callback failed: %@", error);
        reply(NO);
    }];
    NSString *address = @"fd00:7::42";
    [host recordDeviceDecisionOnPort:51042 allowed:YES reason:@"matched_service"
        verifiedPorts:[@"[51042]" dataUsingEncoding:NSUTF8StringEncoding]];
    [host resolveDeviceAddress:address withReply:^(NSData *snapshot) {
        id result = [NSJSONSerialization JSONObjectWithData:snapshot options:0 error:NULL];
        reply([result isEqual:@[@{@"address": address, @"ports": @[@51042]}]]);
    }];
}
@end

int main(void) {
    @autoreleasepool {
        CEDeviceXPCTestFilter *filter = [CEDeviceXPCTestFilter new];
        NSXPCListener *listener = NSXPCListener.anonymousListener;
        listener.delegate = filter;
        [listener resume];
        dispatch_semaphore_t finished = dispatch_semaphore_create(0);
        __block BOOL verified = NO;
        NSXPCConnection *host = [CEDeviceXPCTestHost connectToEndpoint:listener.endpoint completion:^(BOOL accepted) {
            verified = accepted;
            dispatch_semaphore_signal(finished);
        }];
        BOOL timedOut = dispatch_semaphore_wait(finished, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) != 0;
        [host invalidate];
        [filter.connection invalidate];
        [listener invalidate];
        if (timedOut || !verified) {
            fprintf(stderr, "%s\n", timedOut ? "XPC round trip timed out" : "XPC reply did not match");
            return 1;
        }
        puts("Swift/Objective-C anonymous XPC registration and device snapshot round trip passed");
        return 0;
    }
}
