import AppKit

let application = NSApplication.shared
let delegate = PublicDesktopEntry()
application.delegate = delegate
application.run()
