// datashield-vision: the DataShield agent's text reader for photos and scanned PDFs.
//
// Reads one JSON request per line on stdin and writes one JSON answer per line on stdout.
// The recognised text goes back to the agent only; nothing is written to disk or sent over
// the network.
//
//   {"id":1,"op":"status"}                          -> {"id":1,"available":true}
//   {"id":2,"op":"image","path":"/Users/a/x.png"}   -> {"id":2,"lines":["...", "..."]}
//                                                   or {"id":2,"skipped":"too-small"}
//   {"id":3,"op":"pdf","path":"/Users/a/s.pdf","max_pages":3}
//                                                   -> {"id":3,"pages":[["..."],["..."]]}

import CoreGraphics
import Foundation
import ImageIO
import Vision

let minWidth = 300
let minHeight = 200
let maxLines = 400
let maxLineChars = 500

struct Request: Decodable {
    var id: Int
    var op: String
    var path: String?
    var max_pages: Int?
}

func write(_ object: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
          let line = String(data: data, encoding: .utf8) else { return }
    FileHandle.standardOutput.write((line + "\n").data(using: .utf8)!)
}

// Text lines in reading order: top to bottom, then left to right. Pieces of text on the same
// row are joined with a space, so a line Vision splits where a passport's fillers begin comes
// back whole.
func recognise(_ image: CGImage) throws -> [String] {
    let request = VNRecognizeTextRequest()
    request.recognitionLevel = .accurate
    request.usesLanguageCorrection = false // card and ID numbers aren't words
    request.recognitionLanguages = ["en-US"] // Latin letters and digits, as cards and passports print
    let handler = VNImageRequestHandler(cgImage: image, options: [:])
    try handler.perform([request])
    let observations = (request.results ?? []).sorted { a, b in
        let ay = a.boundingBox.midY, by = b.boundingBox.midY
        if abs(ay - by) > 0.01 { return ay > by } // Vision's y grows upwards
        return a.boundingBox.minX < b.boundingBox.minX
    }
    var rows: [(midY: CGFloat, height: CGFloat, pieces: [(x: CGFloat, text: String)])] = []
    for o in observations {
        guard let text = o.topCandidates(1).first?.string else { continue }
        let box = o.boundingBox
        if let i = rows.indices.last, abs(rows[i].midY - box.midY) < max(rows[i].height, box.height) * 0.5 {
            rows[i].pieces.append((box.minX, text))
        } else {
            rows.append((box.midY, box.height, [(box.minX, text)]))
        }
    }
    var lines: [String] = []
    for row in rows.prefix(maxLines) {
        let text = row.pieces.sorted { $0.x < $1.x }.map { $0.text }.joined(separator: " ")
        lines.append(String(text.prefix(maxLineChars)))
    }
    return lines
}

func image(_ path: String) -> [String: Any] {
    let url = URL(fileURLWithPath: path) as CFURL
    guard let source = CGImageSourceCreateWithURL(url, nil) else { return ["skipped": "unreadable"] }
    let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
    let w = props?[kCGImagePropertyPixelWidth] as? Int ?? 0
    let h = props?[kCGImagePropertyPixelHeight] as? Int ?? 0
    // A card photographed sideways is still at least 300 by 200 one way or the other.
    if max(w, h) < minWidth || min(w, h) < minHeight { return ["skipped": "too-small"] }
    // Large photos are read at up to 4,000 pixels on the long side, which is plenty for text.
    let options: [CFString: Any] = [
        kCGImageSourceCreateThumbnailFromImageAlways: true,
        kCGImageSourceCreateThumbnailWithTransform: true,
        kCGImageSourceThumbnailMaxPixelSize: 4000,
    ]
    guard let cg = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else {
        return ["skipped": "unreadable"]
    }
    do {
        return ["lines": try recognise(cg)]
    } catch {
        return ["error": "vision failed"]
    }
}

// Renders a PDF page at twice its size on white, for a scanned PDF with no text layer.
func render(_ page: CGPDFPage) -> CGImage? {
    let box = page.getBoxRect(.mediaBox)
    let scale: CGFloat = 2
    let width = Int(box.width * scale), height = Int(box.height * scale)
    guard width > 0, height > 0, width <= 10000, height <= 10000,
          let ctx = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
                              space: CGColorSpaceCreateDeviceRGB(),
                              bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { return nil }
    ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
    ctx.scaleBy(x: scale, y: scale)
    ctx.translateBy(x: -box.origin.x, y: -box.origin.y)
    ctx.drawPDFPage(page)
    return ctx.makeImage()
}

func pdf(_ path: String, maxPages: Int) -> [String: Any] {
    guard let doc = CGPDFDocument(URL(fileURLWithPath: path) as CFURL) else { return ["skipped": "unreadable"] }
    if doc.isEncrypted && !doc.isUnlocked { return ["skipped": "locked"] }
    var pages: [[String]] = []
    let n = min(doc.numberOfPages, max(1, min(maxPages, 10)))
    for i in 1...max(n, 1) where i <= doc.numberOfPages {
        guard let page = doc.page(at: i), let cg = render(page) else {
            pages.append([])
            continue
        }
        pages.append((try? recognise(cg)) ?? [])
    }
    return ["pages": pages]
}

let decoder = JSONDecoder()
while let line = readLine(strippingNewline: true) {
    guard !line.isEmpty else { continue }
    guard let data = line.data(using: .utf8), let req = try? decoder.decode(Request.self, from: data) else {
        write(["id": 0, "error": "bad request"])
        continue
    }
    var out: [String: Any]
    switch req.op {
    case "status":
        out = ["available": true]
    case "image":
        out = autoreleasepool { image(req.path ?? "") }
    case "pdf":
        out = autoreleasepool { pdf(req.path ?? "", maxPages: req.max_pages ?? 3) }
    default:
        out = ["error": "unknown op"]
    }
    out["id"] = req.id
    write(out)
}
