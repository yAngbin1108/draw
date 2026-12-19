import SwiftUI


enum logsdisplaymode: String, CaseIterable {
    case tabs = "单独标签页"
    case toolbar = "工具栏"
    case content = "主页面"
}

struct SettingsView: View {
    @EnvironmentObject private var mgr: laramgr
    @AppStorage("logsdisplaymode") private var selectedLogDisplayMode: logsdisplaymode = .toolbar
    @AppStorage("loggerNoBS") private var loggerNoBS = true

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("内核读写", value: mgr.dsready ? "已就绪" : "未就绪")
                    LabeledContent("远程调用", value: mgr.rcready ? "已就绪" : "未就绪")
                    LabeledContent("和平绘制", value: mgr.espRunning ? "运行中" : "已停止")
                } header: {
                    HeaderLabel(text: "运行状态", icon: "scope")
                }

                Section {
                    Toggle("简洁日志", isOn: $loggerNoBS)
                    Picker("日志显示位置", selection: $selectedLogDisplayMode) {
                        ForEach(logsdisplaymode.allCases, id: \.self) { mode in
                            Text(mode.rawValue).tag(mode)
                        }
                    }
                    .pickerStyle(.menu)
                } header: {
                    HeaderLabel(text: "应用", icon: "gearshape")
                }

                Section {
                    Text("和平绘制工具")
                    Text("仅保留和平绘制所需的初始化、远程调用、绘制和日志功能。")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                } header: {
                    HeaderLabel(text: "关于", icon: "info.circle")
                }
            }
            .navigationTitle("设置")
        }
    }
}
