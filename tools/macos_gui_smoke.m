// macOS practical GUI/screenshot smoke test: create a WindowServer window,
// render a view, and save the view's own bitmap as PNG (offscreen readback).
// Desktop screen capture (screencapture) is TCC-gated and is not attempted here.
#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>

@interface BoxpiProbeView : NSView
@end
@implementation BoxpiProbeView
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    [[NSColor systemBlueColor] setFill];
    NSRectFill(self.bounds);
}
@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *outPath = argc > 1 ? [NSString stringWithUTF8String:argv[1]] : @"/tmp/boxpi-gui.png";
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        NSWindow *win = [[NSWindow alloc] initWithContentRect:NSMakeRect(40, 40, 320, 200)
                                                    styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                                      backing:NSBackingStoreBuffered
                                                        defer:NO];
        win.title = @"boxpi gui probe";
        BoxpiProbeView *view = [[BoxpiProbeView alloc] initWithFrame:NSMakeRect(0, 0, 320, 200)];
        win.contentView = view;
        [win makeKeyAndOrderFront:nil];
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
        BOOL visible = win.isVisible;
        NSInteger number = win.windowNumber;
        BOOL hasScreen = win.screen != nil;
        printf("gui-window: visible=%d number=%ld screen=%d\n",
               visible ? 1 : 0, (long)number, hasScreen ? 1 : 0);

        NSBitmapImageRep *rep = [view bitmapImageRepForCachingDisplayInRect:view.bounds];
        if (!rep) {
            fprintf(stderr, "gui-screenshot: no bitmap\n");
            return 1;
        }
        [view cacheDisplayInRect:view.bounds toBitmapImageRep:rep];
        NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        if (!png || png.length == 0) {
            fprintf(stderr, "gui-screenshot: no png\n");
            return 1;
        }
        NSError *err = nil;
        if (![png writeToFile:outPath options:NSDataWritingAtomic error:&err]) {
            fprintf(stderr, "gui-screenshot: write error %s\n", err.localizedDescription.UTF8String);
            return 1;
        }
        printf("gui-screenshot: ok bytes=%lu path=%s\n", (unsigned long)png.length, outPath.UTF8String);
        [win orderOut:nil];
        if (!visible || number <= 0 || !hasScreen) {
            fprintf(stderr, "gui-window: no WindowServer connection\n");
            return 2;
        }
        return 0;
    }
}
