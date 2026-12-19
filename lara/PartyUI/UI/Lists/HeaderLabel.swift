import SwiftUI

public struct HeaderLabel: View {
    var text: String
    var icon: String

    public init(text: String, icon: String) {
        self.text = text
        self.icon = icon
    }

    public var body: some View {
        Label(text, systemImage: icon)
    }
}
