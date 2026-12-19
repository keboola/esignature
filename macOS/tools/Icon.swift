import AppKit

let directory = URL(fileURLWithPath: CommandLine.arguments[1])
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let n = CGFloat(size * scale)
        let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(n), pixelsHigh: Int(n),
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
            bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
        let tile = NSBezierPath(roundedRect: NSRect(x: n*0.08, y: n*0.08, width: n*0.84, height: n*0.84),
                                xRadius: n*0.19, yRadius: n*0.19)
        NSGradient(starting: NSColor(srgbRed: 0.04, green: 0.23, blue: 0.53, alpha: 1),
                   ending: NSColor(srgbRed: 0.01, green: 0.69, blue: 0.67, alpha: 1))!.draw(in: tile, angle: 62)
        let symbol = NSImage(systemSymbolName: "signature", accessibilityDescription: nil)!
            .withSymbolConfiguration(.init(paletteColors: [.white]))!
        symbol.draw(in: NSRect(x: n*0.17, y: n*0.265, width: n*0.66, height: n*0.47))
        NSGraphicsContext.restoreGraphicsState()
        let suffix = scale == 1 ? "" : "@2x"
        let name = "icon_\(size)x\(size)\(suffix).png"
        try bitmap.representation(using: .png, properties: [:])!.write(to: directory.appendingPathComponent(name))
    }
}
