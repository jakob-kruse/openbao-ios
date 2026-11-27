#include "bindings/bindings.h"
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

// Defined in src-tauri/src/lib.rs: keeps an openbao:// link until the web view takes it.
extern "C" void openbao_open_url(const char *url);

// tao only reports links that arrive while the app runs (scene:openURLContexts:). A link
// that launches the app comes in the scene's connection options instead, so read those
// before tao's scene delegate connects the scene. tao registers its scene delegate class
// before UIApplicationMain sets the app delegate, so it can be found then.
static void hookSceneConnection(void) {
	Class delegate = objc_getClass("TaoSceneDelegate");
	SEL selector = @selector(scene:willConnectToSession:options:);
	Method method = delegate ? class_getInstanceMethod(delegate, selector) : NULL;
	if (!method) return;
	typedef void (*Connect)(id, SEL, UIScene *, UISceneSession *, UISceneConnectionOptions *);
	Connect original = (Connect)method_getImplementation(method);
	method_setImplementation(method, imp_implementationWithBlock(^(id self, UIScene *scene, UISceneSession *session, UISceneConnectionOptions *options) {
		for (UIOpenURLContext *context in options.URLContexts) {
			openbao_open_url(context.URL.absoluteString.UTF8String);
		}
		// Universal links (https://openbao.j4k4.dev/…) that launch the app come as user activities.
		for (NSUserActivity *activity in options.userActivities) {
			if ([activity.activityType isEqualToString:NSUserActivityTypeBrowsingWeb] && activity.webpageURL) {
				openbao_open_url(activity.webpageURL.absoluteString.UTF8String);
			}
		}
		original(self, selector, scene, session, options);
	}));
}

int main(int argc, char * argv[]) {
	Method setDelegate = class_getInstanceMethod([UIApplication class], @selector(setDelegate:));
	typedef void (*SetDelegate)(id, SEL, id);
	SetDelegate original = (SetDelegate)method_getImplementation(setDelegate);
	method_setImplementation(setDelegate, imp_implementationWithBlock(^(UIApplication *app, id delegate) {
		static dispatch_once_t once;
		dispatch_once(&once, ^{ hookSceneConnection(); });
		original(app, @selector(setDelegate:), delegate);
	}));
	ffi::start_app();
	return 0;
}
