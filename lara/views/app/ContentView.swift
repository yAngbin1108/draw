import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @EnvironmentObject private var mgr: laramgr
    @ObservedObject private var logger = globallogger
    @AppStorage("logsdisplaymode") private var selectedlogsdisplaymode: logsdisplaymode = .toolbar
    @AppStorage("loggerNoBS") private var loggernobs: Bool = true
    @State private var showSettings = false
    @State private var downloadingKernel = false

    var body: some View {
        NavigationStack {
            List {
                if !mgr.hasOffsets {
                    PlainAlert(title: "未找到偏移量", icon: "exclamationmark.triangle.fill", text: "先运行漏洞利用，或获取内核缓存。")
                }
                kernelSection
                remoteCallSection
                espSection
                if weonadebugbuild_pjbweouttahereexclamationmark && mgr.dsready {
                    debugSection
                }
                if selectedlogsdisplaymode == .content {
                    logsSection
                }
            }
            .navigationTitle("和平绘制")
            .toolbar {
                if selectedlogsdisplaymode == .toolbar {
                    Button { mgr.showLogs.toggle() } label: { Image(systemName: "terminal") }
                }
                Button { showSettings.toggle() } label: { Image(systemName: "gear") }
            }
            .sheet(isPresented: $showSettings) { SettingsView() }
        }
    }

    private var kernelSection: some View {
        Section {
            LabeledContent {
                statusIcon(ready: mgr.dsready, running: mgr.dsrunning, failed: mgr.dsattempted && mgr.dsfailed)
            } label: {
                Button("运行漏洞利用") {
                    offsets_init()
                    mgr.run()
                }
                .disabled(mgr.dsready || mgr.dsrunning || isdebugged())
            }
            if !mgr.hasOffsets {
                Button {
                    guard !downloadingKernel else { return }
                    downloadingKernel = true
                    DispatchQueue.global(qos: .userInitiated).async {
                        let ok = fetchkcache() && dlkcache()
                        DispatchQueue.main.async {
                            mgr.hasOffsets = ok
                            downloadingKernel = false
                        }
                    }
                } label: {
                    if downloadingKernel {
                        Label("正在获取内核缓存...", systemImage: "arrow.down.circle")
                    } else {
                        Label("获取内核缓存", systemImage: "arrow.down.circle")
                    }
                }
                .disabled(downloadingKernel || !mgr.dsready)
            } else {
                LabeledContent {
                    if mgr.vfsready && mgr.sbxready {
                        Image(systemName: "checkmark.circle")
                    } else if mgr.vfsrunning || mgr.sbxrunning {
                        ProgressView()
                    }
                } label: {
                    Button("初始化系统") {
                        mgr.vfsinit()
                        mgr.sbxescape()
                    }
                    .disabled(!mgr.dsready || mgr.vfsrunning || mgr.sbxrunning || (mgr.vfsready && mgr.sbxready))
                }
            }
        } header: {
            HeaderLabel(text: "内核读写", icon: "externaldrive")
        }
    }

    private var remoteCallSection: some View {
        Section {
            LabeledContent {
                statusIcon(ready: mgr.rcready, running: mgr.rcrunning, failed: mgr.rcfailed)
            } label: {
                Button("初始化远程调用") {
                    mgr.rcinit(process: "SpringBoard", migbypass: false) { success in
                        mgr.logmsg(success ? "远程调用初始化成功" : "远程调用初始化失败")
                        if !success { mgr.rcfailed = true }
                    }
                }
                .disabled(!mgr.dsready || mgr.rcrunning || mgr.rcready || isdebugged())
            }
            if mgr.rcready {
                Button("销毁远程调用", role: .destructive) { mgr.rcdestroy() }
            }
        } header: {
            HeaderLabel(text: "远程调用", icon: "syringe")
        } footer: {
            Text("绘制功能需要先完成内核读写和 SpringBoard 远程调用初始化。")
                .font(.footnote)
        }
    }

    private var espSection: some View {
        Section {
            Button {
                mgr.espRunning ? mgr.stopESP() : mgr.startESP()
            } label: {
                Label(mgr.espRunning ? "停止和平绘制" : "启动和平绘制", systemImage: mgr.espRunning ? "stop.circle" : "scope")
            }
            .disabled(!mgr.dsready || !mgr.rcready)
            Button("重启 SpringBoard") { mgr.respring() }
        } header: {
            HeaderLabel(text: "和平绘制", icon: "scope")
        }
    }

    private var debugSection: some View {
        Section(header: HeaderLabel(text: "调试信息", icon: "ant")) {
            LabeledContent("内核基址") { Text(String(format: "0x%llx", mgr.kernbase)).font(.system(.body, design: .monospaced)) }
            LabeledContent("内核滑动值") { Text(String(format: "0x%llx", mgr.kernslide)).font(.system(.body, design: .monospaced)) }
        }
    }

    private var logsSection: some View {
        Section(header: HeaderLabel(text: "日志", icon: "terminal")) {
            let combined = logger.logs.joined(separator: "\n")
            Text(loggernobs ? combined : logger.logs.joined(separator: "\n"))
                .font(.system(size: 13, design: .monospaced))
                .textSelection(.enabled)
            Button("复制全部日志") { UIPasteboard.general.string = combined }
            Button("清除日志", role: .destructive) { logger.clear() }
        }
    }

    @ViewBuilder
    private func statusIcon(ready: Bool, running: Bool, failed: Bool) -> some View {
        if ready { Image(systemName: "checkmark.circle").foregroundColor(.green) }
        else if running { ProgressView() }
        else if failed { Image(systemName: "xmark.circle").foregroundColor(.red) }
    }
}
