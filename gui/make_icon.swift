import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count >= 3 else {
    fputs("Usage: swift make_icon.swift <banner.png> <out.iconset>\n", stderr)
    exit(2)
}

let bannerPath = CommandLine.arguments[1]
let outDir = CommandLine.arguments[2]

guard let srcImage = NSImage(contentsOfFile: bannerPath),
      let srcCG = srcImage.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    fputs("Failed to load banner image: \(bannerPath)\n", stderr)
    exit(2)
}

try FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)

func makeMasterIcon(size: Int) -> CGImage? {
    let s = CGFloat(size)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: size * 4,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { return nil }

    ctx.interpolationQuality = .high

    // Standard macOS Dock squircle geometry (transparent outer margin + subtle shadow)
    let inset = s * 0.095
    let innerRect = CGRect(x: inset, y: inset, width: s - inset * 2.0, height: s - inset * 2.0)
    let corner = innerRect.width * 0.2237
    let squircle = CGPath(roundedRect: innerRect, cornerWidth: corner, cornerHeight: corner, transform: nil)

    // Soft downward Dock shadow
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -s * 0.014),
        blur: s * 0.024,
        color: NSColor(calibratedWhite: 0.0, alpha: 0.28).cgColor
    )
    ctx.addPath(squircle)
    ctx.setFillColor(NSColor(calibratedRed: 0.07, green: 0.08, blue: 0.10, alpha: 1.0).cgColor)
    ctx.fillPath()
    ctx.restoreGState()

    // Clip to squircle and draw centered crop of the mascot + glass document
    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()

    let sw = CGFloat(srcCG.width)
    let sh = CGFloat(srcCG.height)
    let side = min(sw, sh) * 0.90
    let cropRect = CGRect(
        x: (sw - side) * 0.50,
        y: (sh - side) * 0.50,
        width: side,
        height: side
    )
    if let cropped = srcCG.cropping(to: cropRect) {
        ctx.draw(cropped, in: innerRect)
    }

    // Subtle single inner rim for edge definition on dark wallpapers
    let rimInset = max(1.0, s * 0.0015)
    let rimRect = innerRect.insetBy(dx: rimInset * 0.5, dy: rimInset * 0.5)
    let rimPath = CGPath(roundedRect: rimRect, cornerWidth: corner - rimInset * 0.5, cornerHeight: corner - rimInset * 0.5, transform: nil)
    ctx.addPath(rimPath)
    ctx.setStrokeColor(NSColor(calibratedWhite: 1.0, alpha: 0.12).cgColor)
    ctx.setLineWidth(rimInset)
    ctx.strokePath()

    ctx.restoreGState()
    return ctx.makeImage()
}

guard let master = makeMasterIcon(size: 1024) else {
    fputs("Failed to generate master 1024px icon\n", stderr)
    exit(2)
}

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (filename, px) in specs {
    let cs = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: px,
        height: px,
        bitsPerComponent: 8,
        bytesPerRow: px * 4,
        space: cs,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { exit(2) }
    ctx.interpolationQuality = .high
    ctx.draw(master, in: CGRect(x: 0, y: 0, width: px, height: px))
    guard let resized = ctx.makeImage() else { exit(2) }
    let rep = NSBitmapImageRep(cgImage: resized)
    guard let data = rep.representation(using: .png, properties: [:]) else { exit(2) }
    try data.write(to: URL(fileURLWithPath: "\(outDir)/\(filename)"))
}
print("Generated iconset at \(outDir)")
