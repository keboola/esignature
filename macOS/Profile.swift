import SwiftUI

struct Profile: Codable, Identifiable, Equatable {
    var id = UUID()
    var title = "Osobní"
    var fingerprint = ""
    var caption = ""
    var font = "Snell Roundhand"
    var ink = 0
    var date = true
    var postSignum: Bool?
    static let colors: [Color] = [Color(red: 0.09, green: 0.24, blue: 0.58),
                                  .black, Color(red: 0, green: 0.39, blue: 0.33)]
}

struct Mark: View {
    let profile: Profile
    let name: String
    let date: Date

    var body: some View {
        HStack(spacing: 5) {
            Rectangle().frame(width: 2)
            VStack(alignment: .leading, spacing: 1) {
                Text(name).font(.custom(profile.font, size: 17)).minimumScaleFactor(0.42)
                if !profile.caption.isEmpty { Text(profile.caption).font(.system(size: 8)) }
                if profile.date {
                    Text(date.formatted(.dateTime.day().month().year().hour().minute().locale(Locale(identifier: "cs_CZ"))))
                        .font(.system(size: 7, design: .monospaced))
                }
            }.lineLimit(1).minimumScaleFactor(0.65)
            Spacer(minLength: 0)
        }
        .padding(5).frame(width: 150, height: 50)
        .foregroundStyle(Profile.colors.indices.contains(profile.ink) ? Profile.colors[profile.ink] : .black)
        .background(.white).clipped()
    }

    @MainActor func png() throws -> Data {
        let renderer = ImageRenderer(content: self)
        renderer.scale = 4
        guard let image = renderer.cgImage,
              let data = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:])
        else { throw Failure("Nelze vykreslit podpis.") }
        return data
    }
}
