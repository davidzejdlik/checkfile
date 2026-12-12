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
    let fullRect = CGRect(x: 0, y: 0, width: s, height: s)

    // macOS icon squircle clip
    let corner = s * 0.22
    let iconPath = CGPath(roundedRect: fullRect.insetBy(dx: s * 0.02, dy: s * 0.02),
                          cornerWidth: corner, cornerHeight: corner, transform: nil)
    ctx.saveGState()
    ctx.addPath(iconPath)
    ctx.clip()

    // Loud rainbow base behind crop
    let gradColors = [
        NSColor(calibratedRed: 1.0, green: 0.0, blue: 1.0, alpha: 1.0).cgColor,
        NSColor(calibratedRed: 0.0, green: 1.0, blue: 1.0, alpha: 1.0).cgColor,
        NSColor(calibratedRed: 0.0, green: 1.0, blue: 0.0, alpha: 1.0).cgColor,
        NSColor(calibratedRed: 1.0, green: 1.0, blue: 0.0, alpha: 1.0).cgColor,
    ] as CFArray
    if let grad = CGGradient(colorsSpace: colorSpace, colors: gradColors, locations: [0.0, 0.35, 0.7, 1.0]) {
        ctx.drawLinearGradient(grad, start: CGPoint(x: 0, y: s), end: CGPoint(x: s, y: 0), options: [])
    }

    // Center-square crop around the white featureless mascot & magnifying glass
    let sw = CGFloat(srcCG.width)
    let sh = CGFloat(srcCG.height)
    let side = min(sw, sh) * 0.88
    let cropRect = CGRect(
        x: (sw - side) * 0.5,
        y: (sh - side) * 0.48,
        width: side,
        height: side
    )
    if let cropped = srcCG.cropping(to: cropRect) {
        let imgInset = s * 0.085
        let target = fullRect.insetBy(dx: imgInset, dy: imgInset)
        let innerPath = CGPath(roundedRect: target, cornerWidth: corner * 0.75, cornerHeight: corner * 0.75, transform: nil)
        ctx.saveGState()
        ctx.addPath(innerPath)
        ctx.clip()
        ctx.draw(cropped, in: target)
        ctx.restoreGState()
    }

    // Clashing triple-neon bevel frames
    let borders: [(CGFloat, CGFloat, NSColor)] = [
        (0.035, 0.042, NSColor(calibratedRed: 1.0, green: 0.0, blue: 1.0, alpha: 1.0)),
        (0.062, 0.028, NSColor(calibratedRed: 0.0, green: 1.0, blue: 0.0, alpha: 1.0)),
        (0.085, 0.018, NSColor(calibratedRed: 0.0, green: 1.0, blue: 1.0, alpha: 1.0)),
    ]
    for (insetFrac, widthFrac, col) in borders {
        let r = fullRect.insetBy(dx: s * insetFrac, dy: s * insetFrac)
        let p = CGPath(roundedRect: r, cornerWidth: corner * 0.82, cornerHeight: corner * 0.82, transform: nil)
        ctx.addPath(p)
        ctx.setStrokeColor(col.cgColor)
        ctx.setLineWidth(s * widthFrac)
        ctx.strokePath()
    }

    // Tacky dashed yellow highlight ring
    let dashRect = fullRect.insetBy(dx: s * 0.092, dy: s * 0.092)
    let dashPath = CGPath(roundedRect: dashRect, cornerWidth: corner * 0.74, cornerHeight: corner * 0.74, transform: nil)
    ctx.saveGState()
    ctx.addPath(dashPath)
    ctx.setStrokeColor(NSColor.yellow.cgColor)
    ctx.setLineWidth(s * 0.012)
    ctx.setLineDash(phase: 0, lengths: [s * 0.04, s * 0.025])
    ctx.strokePath()
    ctx.restoreGState()

    // Tilted 12-point bright yellow starburst badge in top-right corner
    let cx = s * 0.74
    let cy = s * 0.75
    let outerR = s * 0.23
    let innerR = s * 0.145
    let points = 12
    let star = CGMutablePath()
    for i in 0..<(points * 2) {
        let angle = (CGFloat(i) * .pi / CGFloat(points)) - 0.31
        let rad = (i % 2 == 0) ? outerR : innerR
        let pt = CGPoint(x: cx + cos(angle) * rad, y: cy + sin(angle) * rad)
        if i == 0 { star.move(to: pt) } else { star.addLine(to: pt) }
    }
    star.closeSubpath()

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: s * 0.015, height: -s * 0.018), blur: s * 0.02, color: NSColor.black.cgColor)
    ctx.addPath(star)
    ctx.setFillColor(NSColor.yellow.cgColor)
    ctx.fillPath()
    ctx.restoreGState()

    ctx.addPath(star)
    ctx.setStrokeColor(NSColor.red.cgColor)
    ctx.setLineWidth(s * 0.018)
    ctx.strokePath()

    // Draw "PRO\nMAX!" inside starburst using Comic Sans MS Bold
    let nsCtx = NSGraphicsContext(cgContext: ctx, flipped: false)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = nsCtx

    let font = NSFont(name: "ComicSansMS-Bold", size: s * 0.078)
        ?? NSFont(name: "Comic Sans MS", size: s * 0.078)
        ?? NSFont.boldSystemFont(ofSize: s * 0.078)
    let para = NSMutableParagraphStyle()
    para.alignment = .center
    para.maximumLineHeight = s * 0.082
    let attrs: [NSAttributedString.Key: Any] = [
        .font: font,
        .foregroundColor: NSColor.red,
        .strokeColor: NSColor.black,
        .strokeWidth: -3.5,
        .paragraphStyle: para,
    ]
    let badgeText = NSAttributedString(string: "PRO\nMAX!", attributes: attrs)
    ctx.saveGState()
    ctx.translateBy(x: cx, y: cy)
    ctx.rotate(by: -0.28)
    let tb = badgeText.size()
    badgeText.draw(in: CGRect(x: -tb.width * 0.5, y: -tb.height * 0.52, width: tb.width, height: tb.height))
    ctx.restoreGState()

    // MS Paint sparkles
    func drawSparkle(x: CGFloat, y: CGFloat, r: CGFloat, color: NSColor) {
        let sp = CGMutablePath()
        for i in 0..<8 {
            let a = CGFloat(i) * .pi / 4.0
            let len = (i % 2 == 0) ? r : r * 0.28
            let p = CGPoint(x: x + cos(a) * len, y: y + sin(a) * len)
            if i == 0 { sp.move(to: p) } else { sp.addLine(to: p) }
        }
        sp.closeSubpath()
        ctx.addPath(sp)
        ctx.setFillColor(color.cgColor)
        ctx.fillPath()
    }
    drawSparkle(x: s * 0.19, y: s * 0.81, r: s * 0.07, color: .yellow)
    drawSparkle(x: s * 0.82, y: s * 0.21, r: s * 0.065, color: .white)
    drawSparkle(x: s * 0.20, y: s * 0.22, r: s * 0.055, color: NSColor(calibratedRed: 0.0, green: 1.0, blue: 1.0, alpha: 1.0))

    NSGraphicsContext.restoreGraphicsState()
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
