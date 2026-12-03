#import <Foundation/Foundation.h>

@protocol CEDeviceRegistration
- (void)registerDeviceResolverWithReply:(void (^)(BOOL accepted))reply;
@end

@protocol CEDeviceResolving
- (void)resolveDeviceAddress:(NSString *)address withReply:(void (^)(NSData *snapshot))reply;
- (void)recordDeviceDecisionOnPort:(NSInteger)port allowed:(BOOL)allowed reason:(NSString *)reason verifiedPorts:(NSData *)ports;
@end

typedef NS_ENUM(NSUInteger, CEDeviceRequestStatus) {
    CEDeviceRequestNoHost = 0,
    CEDeviceRequestPending,
    CEDeviceRequestBusy,
};

@interface CEDeviceFlowResolver : NSObject
- (instancetype)initWithOwner:(uid_t)owner hostID:(NSString *)hostID team:(NSString *)team;
- (void)start;
- (void)stop;
- (CEDeviceRequestStatus)requestSnapshotForAddress:(NSString *)address completion:(void (^)(NSData *snapshot))completion;
- (void)mirrorDecisionOnPort:(NSInteger)port allowed:(BOOL)allowed reason:(NSString *)reason verifiedPorts:(NSArray<NSNumber *> *)ports;
@end
