import AppKit

// Editable vector drawing; render each ICNS size directly for crisp small icons.
let root = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let iconset = root.appendingPathComponent("build/AppIcon.iconset", isDirectory: true)
let assets = root.appendingPathComponent("assets", isDirectory: true)
try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
try FileManager.default.createDirectory(at: assets, withIntermediateDirectories: true)

func color(_ red: CGFloat, _ green: CGFloat, _ blue: CGFloat) -> NSColor {
    NSColor(srgbRed: red, green: green, blue: blue, alpha: 1)
}

func drawIcon(size: Int, destination: URL) throws {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let graphics = NSGraphicsContext(bitmapImageRep: bitmap)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = graphics
    graphics.imageInterpolation = .high
    graphics.shouldAntialias = true
    graphics.cgContext.scaleBy(x: CGFloat(size) / 1024, y: CGFloat(size) / 1024)

    let tile = NSBezierPath(roundedRect: NSRect(x: 90, y: 90, width: 844, height: 844),
                            xRadius: 190, yRadius: 190)
    NSGraphicsContext.saveGraphicsState()
    let shadow = NSShadow()
    shadow.shadowColor = NSColor.black.withAlphaComponent(0.16)
    shadow.shadowBlurRadius = 25
    shadow.shadowOffset = NSSize(width: 0, height: -12)
    shadow.set()
    color(0.72, 0.34, 0.22).setFill()
    tile.fill()
    NSGraphicsContext.restoreGraphicsState()
    NSGradient(starting: color(0.69, 0.31, 0.21), ending: color(0.84, 0.48, 0.34))!
        .draw(in: tile, angle: 90)
    NSColor.white.withAlphaComponent(0.12).setStroke()
    tile.lineWidth = 2
    tile.stroke()

    // An open doorway is the same symbol used inside the entry window.
    let frame = NSBezierPath()
    frame.move(to: NSPoint(x: 338, y: 285))
    frame.line(to: NSPoint(x: 338, y: 727))
    frame.curve(to: NSPoint(x: 376, y: 765), controlPoint1: NSPoint(x: 338, y: 752), controlPoint2: NSPoint(x: 350, y: 765))
    frame.line(to: NSPoint(x: 648, y: 765))
    frame.curve(to: NSPoint(x: 686, y: 727), controlPoint1: NSPoint(x: 674, y: 765), controlPoint2: NSPoint(x: 686, y: 752))
    frame.line(to: NSPoint(x: 686, y: 285))
    frame.lineWidth = 44
    frame.lineCapStyle = .round
    frame.lineJoinStyle = .round
    color(1, 0.97, 0.91).setStroke()
    frame.stroke()

    let door = NSBezierPath()
    door.move(to: NSPoint(x: 362, y: 724))
    door.line(to: NSPoint(x: 567, y: 644))
    door.curve(to: NSPoint(x: 580, y: 625), controlPoint1: NSPoint(x: 576, y: 640), controlPoint2: NSPoint(x: 580, y: 634))
    door.line(to: NSPoint(x: 580, y: 245))
    door.curve(to: NSPoint(x: 561, y: 232), controlPoint1: NSPoint(x: 580, y: 233), controlPoint2: NSPoint(x: 573, y: 228))
    door.line(to: NSPoint(x: 362, y: 299))
    door.close()
    NSGradient(starting: color(1, 0.94, 0.83), ending: color(1, 0.99, 0.96))!
        .draw(in: door, angle: 90)
    color(0.73, 0.36, 0.24).setFill()
    NSBezierPath(roundedRect: NSRect(x: 532, y: 416, width: 15, height: 45), xRadius: 7.5, yRadius: 7.5).fill()

    graphics.flushGraphics()
    NSGraphicsContext.restoreGraphicsState()
    guard let png = bitmap.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "ClaudeEntry.Icon", code: 1)
    }
    try png.write(to: destination, options: .atomic)
}

for size in [16, 32, 128, 256, 512] {
    try drawIcon(size: size, destination: iconset.appendingPathComponent("icon_\(size)x\(size).png"))
    try drawIcon(size: size * 2, destination: iconset.appendingPathComponent("icon_\(size)x\(size)@2x.png"))
}
try drawIcon(size: 1024, destination: assets.appendingPathComponent("AppIcon.png"))
