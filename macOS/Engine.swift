import Foundation

struct Request: Encodable {
    let pdf: Data
    let page: Int
    var x: Double?
    var y: Double?
    var mark: Data?
    var chain: [Data]?
    var lock = false
}

struct Response: Decodable {
    let image, attributes, result: Data?
    let count: Int?
    let width, height: Double?
    let error, digest: String?
}

enum Engine {
    static func run(_ request: Request, sign: ((Data, String) throws -> Data)? = nil) throws -> Response {
        let root = Bundle.main.resourceURL!.resolvingSymlinksInPath().path
        let python = root + "/runtime/bin/python3.14"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
        process.arguments = ["-D", "ROOT=" + root, "-D", "PYTHON=" + python, "-f", root + "/worker.sb",
                             python, "-I", "-B", "-S", root + "/worker.py"]
        process.currentDirectoryURL = URL(fileURLWithPath: root)
        process.environment = ["LANG": "en_US.UTF-8", "PYMUPDF_MESSAGE": "fd:2", "PYMUPDF_LOG": "fd:2"]
        let input = Pipe(), output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        let writer = input.fileHandleForWriting
        let reader = output.fileHandleForReading
        try process.run()
        let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 90, execute: timeout)
        defer {
            timeout.cancel()
            try? writer.close()
            try? reader.close()
            if process.isRunning { process.terminate() }
        }
        let invalid = Failure("PDF proces nedokončil operaci. Zkontrolujte soubor a instalaci aplikace.")
        func read(_ size: Int) throws -> Data {
            var bytes = Data()
            while bytes.count < size {
                guard let chunk = try reader.read(upToCount: min(1048576, size - bytes.count)),
                      !chunk.isEmpty else { throw invalid }
                bytes.append(chunk)
            }
            return bytes
        }
        func receive() throws -> Response {
            let size = try read(4).reduce(0) { ($0 << 8) | Int($1) }
            guard size > 0, size <= 125 * 1024 * 1024 else { throw invalid }
            let message = try JSONDecoder().decode(Response.self, from: read(size))
            if let error = message.error { throw Failure(error) }
            return message
        }
        try writer.write(contentsOf: JSONEncoder().encode(request))
        try writer.write(contentsOf: Data([10]))
        let message = try receive()
        guard let sign else { return message }
        // Exactly one CMS signed-attributes request per user authorization.
        guard let attributes = message.attributes, attributes.first == 0x31, attributes.count <= 8192,
              let digest = message.digest else { throw invalid }
        let signature = try sign(attributes, digest)
        try writer.write(contentsOf: signature.base64EncodedData() + Data([10]))
        let final = try receive()
        guard let pdf = final.result, pdf.starts(with: "%PDF-".utf8) else { throw invalid }
        return final
    }
}
