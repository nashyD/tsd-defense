// Draws the app icon as a 1024 px PNG.
//
//   xcrun swift make_icon.swift <out.png>
//
// The picture is an annunciator panel: a dark rounded square with a
// 3 by 3 grid of lamps. Seven lamps are dim, one is lit red and one is
// lit white. Everything is drawn here with CoreGraphics. No image files
// are read.

import CoreGraphics
import Foundation
import ImageIO

// Sizes, in pixels on the 1024 px canvas.
let canvas: CGFloat = 1024
let bodySide: CGFloat = 824
let bodyRadius: CGFloat = 185
let lampSide: CGFloat = 150
let lampGap: CGFloat = 62
let lampRadius: CGFloat = 34

// Which lamps are lit, as (row, column) counted from the top left.
// The top right corner stays dim because the Dock draws its badge there.
let redLamp = (row: 1, column: 1)
let whiteLamp = (row: 0, column: 0)

let space = CGColorSpace(name: CGColorSpace.sRGB)!

func color(_ hex: UInt32, alpha: CGFloat = 1) -> CGColor {
    let parts: [CGFloat] = [
        CGFloat((hex >> 16) & 0xFF) / 255,
        CGFloat((hex >> 8) & 0xFF) / 255,
        CGFloat(hex & 0xFF) / 255,
        alpha,
    ]
    return CGColor(colorSpace: space, components: parts)!
}

func roundedSquare(_ rect: CGRect, radius: CGFloat) -> CGPath {
    CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
}

guard CommandLine.arguments.count == 2 else {
    FileHandle.standardError.write(Data("usage: make_icon.swift <out.png>\n".utf8))
    exit(2)
}
let output = URL(fileURLWithPath: CommandLine.arguments[1])

guard let context = CGContext(
    data: nil, width: Int(canvas), height: Int(canvas),
    bitsPerComponent: 8, bytesPerRow: 0, space: space,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
else {
    FileHandle.standardError.write(Data("could not make a drawing context\n".utf8))
    exit(1)
}

// CoreGraphics counts y upward from the bottom edge.
let bodyOrigin = (canvas - bodySide) / 2
let bodyRect = CGRect(x: bodyOrigin, y: bodyOrigin, width: bodySide, height: bodySide)
let body = roundedSquare(bodyRect, radius: bodyRadius)

// Body with a very soft shadow under it.
context.saveGState()
context.setShadow(offset: CGSize(width: 0, height: -12), blur: 30, color: color(0x000000, alpha: 0.30))
context.addPath(body)
context.setFillColor(color(0x161D1B))
context.fillPath()
context.restoreGState()

// Ground: a slight gradient, lighter at the top.
context.saveGState()
context.addPath(body)
context.clip()
let ground = CGGradient(
    colorsSpace: space,
    colors: [color(0x1F2A27), color(0x161D1B)] as CFArray,
    locations: [0, 1])!
context.drawLinearGradient(
    ground,
    start: CGPoint(x: 0, y: bodyRect.maxY),
    end: CGPoint(x: 0, y: bodyRect.minY),
    options: [])

// Lamps. The clip above keeps the red glow inside the body.
let gridSide = lampSide * 3 + lampGap * 2
let gridLeft = (canvas - gridSide) / 2
let gridTop = (canvas + gridSide) / 2

for row in 0..<3 {
    for column in 0..<3 {
        let rect = CGRect(
            x: gridLeft + CGFloat(column) * (lampSide + lampGap),
            y: gridTop - lampSide - CGFloat(row) * (lampSide + lampGap),
            width: lampSide, height: lampSide)
        let lamp = roundedSquare(rect, radius: lampRadius)

        var fill = color(0x3B4845)
        if (row, column) == redLamp {
            fill = color(0xFF5A47)
            // Soft glow: the same shape drawn once with a wide red shadow.
            context.saveGState()
            context.setShadow(offset: .zero, blur: 70, color: color(0xFF5A47, alpha: 0.55))
            context.addPath(lamp)
            context.setFillColor(fill)
            context.fillPath()
            context.restoreGState()
        } else if (row, column) == whiteLamp {
            fill = color(0xEEF1EC)
        }

        context.addPath(lamp)
        context.setFillColor(fill)
        context.fillPath()
    }
}
context.restoreGState()

guard let image = context.makeImage(),
      let destination = CGImageDestinationCreateWithURL(output as CFURL, "public.png" as CFString, 1, nil)
else {
    FileHandle.standardError.write(Data("could not write \(output.path)\n".utf8))
    exit(1)
}
CGImageDestinationAddImage(destination, image, nil)
guard CGImageDestinationFinalize(destination) else {
    FileHandle.standardError.write(Data("could not write \(output.path)\n".utf8))
    exit(1)
}
