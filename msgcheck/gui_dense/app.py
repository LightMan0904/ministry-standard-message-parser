"""V0.9.1 compact reference-style workbench (PySide6, lazy core imports)."""
from __future__ import annotations
import json, os, sys, time
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QFont, QFontDatabase
from PySide6.QtWidgets import (QApplication,QAbstractItemView,QFileDialog,QFrame,QHBoxLayout,QLabel,QMainWindow,QMenu,QPlainTextEdit,QPushButton,QSizePolicy,QSplitter,QTableWidget,QTableWidgetItem,QTabWidget,QToolButton,QVBoxLayout,QWidget)
from .. import APP_NAME, PRODUCT_STAGE, VERSION
DIR={"terminal_to_platform":"终端→平台","platform_to_terminal":"平台→终端"}
STYLE="""QMainWindow,QWidget{background:#f4f6f9;color:#1f2329;font-family:'Microsoft YaHei UI';font-size:9pt}QFrame#bar{background:#e9edf2;border:1px solid #c9d0d9;border-radius:3px}QPushButton,QToolButton{background:#f8fafc;border:1px solid #b9c1cc;border-radius:3px;padding:3px 9px;color:#1f2329}QPushButton:hover,QToolButton:hover{background:#e8f0fb;border-color:#6b9bd2}QTableWidget{background:#fff;alternate-background-color:#eef1f5;gridline-color:#d9dee5;border:1px solid #c9d0d9;selection-background-color:#d7e7ff;selection-color:#16202b}QHeaderView::section{background:#e9edf2;border:0;border-right:1px solid #d3d9e1;border-bottom:1px solid #c9d0d9;padding:3px 6px;color:#344054;font-weight:600}QTabBar::tab{background:#e9edf2;border:1px solid #c9d0d9;padding:4px 14px;margin-right:1px}QTabBar::tab:selected{background:#fff;color:#175cd3;font-weight:600}QLabel#overviewTitle{font-weight:700;color:#344054;padding:4px 2px;background:#e9edf2;border-bottom:1px solid #c9d0d9}QLabel#status{background:#e9edf2;border-top:1px solid #c9d0d9;padding:2px 8px;color:#475467}QPlainTextEdit{background:#fff;border:1px solid #b9c1cc}"""
def item(text,align=None,color=None,bold=False,tip=None):
    it=QTableWidgetItem(str(text)); it.setFlags(it.flags()&~Qt.ItemFlag.ItemIsEditable)
    if align is not None: it.setTextAlignment(align)
    if color: it.setForeground(QColor(color))
    if bold: f=it.font(); f.setBold(True); it.setFont(f)
    if tip: it.setToolTip(tip)
    return it
def key_line(e):
    if e.integrity!="pass": return "未通过完整性："+("；".join(e.gaps[:1]) or e.integrity)
    if not e.modeled: return "仅结构解码，无业务摘要"
    by={o.path:o for o in e.observations}
    if e.kind=="location.report":
        un=("state.positioned" in by and not by["state.positioned"].value); p=[]
        if un: p.append("未定位")
        if "position.latitude" in by and not un and not e.data.get("encrypted"): p += [by["position.latitude"].display,by["position.longitude"].display]
        p += [by[k].display for k in ("motion.speed",) if k in by]
        p += [o.display for o in e.observations if o.group=="state" and o.prominent and (o.path!="state.positioned" or not un)]
        a=by.get("alarm.active"); p += ["报警："+"、".join(a.value)] if a and a.value else []
        if un: p.append("坐标仅原值，见详情")
        return " · ".join(p)
    if e.kind=="ack.general":
        a=e.data.get("ack") or {}; return f"应答流水 {a.get('serial')} → {a.get('response_id_hex')} · {a.get('result_label') or '未定义结果'}"
    return "；".join(o.display for o in e.observations[:3]) or "无摘要"
class WorkbenchWindow(QMainWindow):
    def __init__(self,app=None):
        super().__init__(); self.qapp=app; self.setWindowTitle(f"{APP_NAME} V{VERSION} {PRODUCT_STAGE}（离线）"); self.resize(1400,860); self.setMinimumSize(1180,720)
        self.report=None; self.events=[]; self.selected=None; self.filter=None; self.current_bulk_report=None; self.summary_text=""; self.fields={}; self._build(); QTimer.singleShot(0,self._preload)
    def _btn(self,t,slot,parent=None):
        b=QPushButton(t,parent); b.setCursor(Qt.CursorShape.PointingHandCursor); b.clicked.connect(slot); return b
    def _preload(self):
        try:
            from ..capture import capture_from_bytes  # noqa
            from ..insight.bulk import analyze_capture, render_bulk_brief  # noqa
        except Exception: pass
    def _build(self):
        c=QWidget(self); self.setCentralWidget(c); v=QVBoxLayout(c); v.setContentsMargins(8,8,8,2); v.setSpacing(5)
        bar=QFrame(); bar.setObjectName("bar"); h=QHBoxLayout(bar); h.setContentsMargins(6,4,6,4); h.setSpacing(5)
        self.open_button=self._btn("打开日志…",self.open_dialog,bar); self.paste_button=self._btn("粘贴日志",self.toggle_paste,bar); self.file_label=QLabel("未打开日志",bar); self.file_label.setStyleSheet("color:#475467;padding:0 8px")
        h.addWidget(self.open_button); h.addWidget(self.paste_button); h.addWidget(self.file_label); h.addStretch(1)
        self.copy_summary_button=self._btn("复制摘要",self.copy_summary,bar); self.export_button=QToolButton(bar); self.export_button.setText("导出"); self.export_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        menu=QMenu(self.export_button); self.export_menu=menu; self.export_summary_action=menu.addAction("导出摘要…",self.export_summary); self.export_json_action=menu.addAction("导出核对结果 JSON…",self.export_json); self.export_button.setMenu(menu); h.addWidget(self.copy_summary_button); h.addWidget(self.export_button); v.addWidget(bar)
        self.paste_panel=QFrame(); pv=QVBoxLayout(self.paste_panel); pv.setContentsMargins(0,0,0,0); self.paste_edit=QPlainTextEdit(); self.paste_edit.setPlaceholderText("粘贴十六进制或串口/Text/Hand 文本…"); self.paste_edit.setFixedHeight(108); pv.addWidget(self.paste_edit)
        ph=QHBoxLayout(); ph.addStretch(1); self.validate_paste_button=self._btn("核对粘贴内容",self.analyze_paste); ph.addWidget(self.validate_paste_button); self.paste_panel.hide(); pv.addLayout(ph); v.addWidget(self.paste_panel)
        self.summary_label=QLabel("打开 .rtf / .txt 日志，或粘贴文本；结果直接显示在上报消息表中。"); self.summary_label.setWordWrap(True); self.summary_label.setContentsMargins(8,3,8,3); self.summary_label.setStyleSheet("background:#e9edf2;border-top:1px solid #c9d0d9;border-bottom:1px solid #c9d0d9;color:#475467"); v.addWidget(self.summary_label)
        split=QSplitter(Qt.Orientation.Horizontal); self.tabs=QTabWidget(); self.message_table=QTableWidget(0,5); self.message_table.setHorizontalHeaderLabels(["#","类型","方向","流水","关键读数"]); self.message_table.verticalHeader().setVisible(False); self.message_table.setAlternatingRowColors(True); self.message_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows); self.message_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection); self.message_table.setShowGrid(False); self.message_table.verticalHeader().setDefaultSectionSize(28); self.message_table.horizontalHeader().setStretchLastSection(True)
        for i,w in enumerate((46,132,88,62)): self.message_table.setColumnWidth(i,w)
        self.message_table.itemSelectionChanged.connect(self._row_changed); self.tabs.addTab(self.message_table,"消息表"); split.addWidget(self.tabs)
        self.overview_panel=QWidget(); ov=QVBoxLayout(self.overview_panel); ov.setContentsMargins(0,0,0,0); ov.setSpacing(0); t=QLabel("  核对概览"); t.setObjectName("overviewTitle"); ov.addWidget(t)
        self.overview_table=QTableWidget(0,2); self.overview_table.verticalHeader().setVisible(False); self.overview_table.horizontalHeader().setVisible(False); self.overview_table.setShowGrid(False); self.overview_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.overview_table.setAlternatingRowColors(True); self.overview_table.verticalHeader().setDefaultSectionSize(30); self.overview_table.setColumnWidth(0,180); self.overview_table.setColumnWidth(1,55); self.overview_table.cellClicked.connect(self._overview_clicked); ov.addWidget(self.overview_table,1)
        self.overview_footer=QLabel(""); self.overview_footer.setWordWrap(True); self.overview_footer.setStyleSheet("color:#5b6470;padding:5px 6px;font-size:8pt;background:#f4f6f9"); ov.addWidget(self.overview_footer); split.addWidget(self.overview_panel); split.setSizes([1060,260]); split.setStretchFactor(0,1); v.addWidget(split,1)
        self.detail=QTabWidget(); self.detail.setMaximumHeight(250); self.readings_table=QTableWidget(0,3); self.readings_table.setHorizontalHeaderLabels(["项目","有效值 / 口径","原始值"]); self.readings_table.verticalHeader().setVisible(False); self.readings_table.setAlternatingRowColors(True); self.readings_table.setShowGrid(False); self.readings_table.verticalHeader().setDefaultSectionSize(25); self.readings_table.horizontalHeader().setStretchLastSection(True); self.readings_table.setColumnWidth(0,140); self.readings_table.setColumnWidth(1,680); self.readings_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.readings_table.itemSelectionChanged.connect(self._reading_changed); self.detail.addTab(self.readings_table,"关键读数")
        self.fields_table=QTableWidget(0,3); self.fields_table.setHorizontalHeaderLabels(["字段","值","偏移 / 口径"]); self.fields_table.verticalHeader().setVisible(False); self.fields_table.setAlternatingRowColors(True); self.fields_table.setShowGrid(False); self.fields_table.verticalHeader().setDefaultSectionSize(25); self.fields_table.horizontalHeader().setStretchLastSection(True); self.fields_table.setColumnWidth(0,200); self.fields_table.setColumnWidth(1,540); self.fields_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.detail.addTab(self.fields_table,"字段明细")
        self.hex_view=QPlainTextEdit(); self.hex_view.setReadOnly(True); self.hex_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap); f=QFont("Consolas"); f.setPointSize(9); self.hex_view.setFont(f); self.hex_view.setStyleSheet("background:#fff"); self.detail.addTab(self.hex_view,"原始字节"); v.addWidget(self.detail)
        self.status_label=QLabel("就绪 · 离线 · 仅读取所选日志"); self.status_label.setObjectName("status"); v.addWidget(self.status_label); self._set_actions(False)
    def _status(self,t): self.status_label.setText(t+f"    ·    {APP_NAME} V{VERSION} {PRODUCT_STAGE}")
    def _set_actions(self,on):
        for w in (self.copy_summary_button,self.export_button): w.setEnabled(on)
    def _modules(self):
        from ..capture import capture_from_bytes,capture_from_text
        from ..insight.bulk import analyze_capture,render_bulk_brief
        return capture_from_bytes,capture_from_text,analyze_capture,render_bulk_brief
    def open_dialog(self):
        path,_=QFileDialog.getOpenFileName(self,"打开日志","","日志 (*.rtf *.rft *.txt *.log);;所有文件 (*.*)")
        if path: self.open_file(path)
    def open_file(self,path,wait=True):
        t0=time.perf_counter()
        try: data=open(path,"rb").read()
        except OSError as exc: self.summary_label.setText(f"无法读取日志：{exc.strerror or exc}"); self._set_actions(False); return False
        self._status("正在读取与核对…"); QApplication.processEvents(); ok=self.load_bytes(data,os.path.basename(path))
        if ok: self._status(f"已打开 {os.path.basename(path)} · 打开到首屏 {int((time.perf_counter()-t0)*1000)} ms · 离线")
        return ok
    def load_bytes(self,data,name="<数据>",wait=True):
        cfb,_,analyze,render=self._modules()
        try: rep=analyze(cfb(data,name,1))
        except Exception as exc: self.report=None; self._set_actions(False); self.summary_label.setText(f"核对失败（{type(exc).__name__}）：{exc}"); return False
        self._show(rep,render(rep)); return bool(rep.events)
    def analyze_paste(self): self.analyze_text(self.paste_edit.toPlainText())
    def analyze_text(self,text,wait=True):
        if not text.strip(): self.summary_label.setText("输入为空：请粘贴十六进制或串口日志文本。"); self._set_actions(False); return False
        _,cft,analyze,render=self._modules()
        try: rep=analyze(cft(text,"粘贴日志",1))
        except Exception as exc: self.summary_label.setText(f"核对失败（{type(exc).__name__}）：{exc}"); return False
        self._show(rep,render(rep)); self.paste_panel.hide(); return bool(rep.events)
    def _show(self,rep,brief):
        self.report=rep; self.current_bulk_report=rep; self.summary_text=brief; self.events=list(rep.events); self.filter=None; meta=rep.format_meta or {}; kind="RTF" if rep.input_format=="rtf" else "日志"
        self.file_label.setText(f"{rep.source_name}  {rep.original_size/1024:.1f} KB"+(f" → {meta.get('decoded_lines')}行" if meta.get("decoded_lines") else "")); self._fill_table(); has=bool(self.events); self._set_actions(has and rep.exit_code!=2); self.summary_label.setText(("核对完成：" if has else "未识别到协议帧：")+rep.headline); self._fill_overview()
        if self.events: self.message_table.selectRow(0); self._row_changed()
        else: self.readings_table.setRowCount(0); self.fields_table.setRowCount(0); self.hex_view.setPlainText("")
        self._status(f"核对完成 · 解析 {sum(rep.timings_ms.values()):.0f} ms · 数据只在本机内存")
    def _visible(self):
        return self.events if self.filter is None else [e for e in self.events if (e.label or f"0x{e.message_id:04X}")==self.filter]
    def _fill_table(self):
        evs=self._visible(); self.message_table.setRowCount(len(evs))
        for r,e in enumerate(evs):
            key=key_line(e); vals=[f"#{e.frame_index}",e.label or f"0x{e.message_id:04X}",DIR.get(e.direction,"—"),str(e.header_serial if e.header_serial is not None else "—"),key]
            for c,val in enumerate(vals):
                it=item(val,color="#b42318" if e.integrity=="fail" else None,tip=key if c==4 else None)
                if c==0: it.setTextAlignment(Qt.AlignmentFlag.AlignRight|Qt.AlignmentFlag.AlignVCenter)
                self.message_table.setItem(r,c,it)
            self.message_table.item(r,0).setData(Qt.ItemDataRole.UserRole,e.frame_index)
        self.tabs.setTabText(0,f"消息表 ({len(evs)})" if self.filter is None else f"消息表 · {self.filter} ({len(evs)})"); self.tabs.setCurrentIndex(0)
    def _fill_overview(self):
        rep=self.report; counts={}
        for e in self.events:
            name=e.label or f"0x{e.message_id:04X}"; counts[name]=counts.get(name,0)+1
        rows=[("全部消息",str(len(self.events)))]+sorted(counts.items(),key=lambda x:(-x[1],x[0])); c=rep.coverage
        rows += [("字段匹配",str(c.get("relations_confirmed",0))),("确定错误",str(c.get("findings_error",0))),("需注意",str(c.get("findings_attention",0))),("待解释类型",str(c.get("unknown_types",0)))]
        for g in rep.unknown_groups[:6]:
            lab=g["label"] or g["code"]
            if g["code"]=="extension.reserved": lab=f"保留 {lab}（可看1078参考）"
            elif g["code"]=="extension.vendor": lab=f"厂商 {lab}"
            elif g["code"]=="semantic.not_modeled": lab="仅结构解码消息"
            rows.append((lab,str(g["count"])))
        self.overview_table.setRowCount(len(rows))
        for r,(a,b) in enumerate(rows):
            self.overview_table.setItem(r,0,item(a)); self.overview_table.setItem(r,1,item(b,align=Qt.AlignmentFlag.AlignRight|Qt.AlignmentFlag.AlignVCenter,bold=(r<=len(counts)),color="#1a73e8" if r<=len(counts) else None))
        self.overview_footer.setText(f"非协议数据记录 {c.get('non_protocol_records',0)} 条 · 内部日志 {c.get('context_records',0)} 条\n未识别/未提取 {c.get('unparsed_records',0)} 条；均未参与帧判定。")
    def _overview_clicked(self,row,col):
        a=self.overview_table.item(row,0).text(); names={e.label or f"0x{e.message_id:04X}" for e in self.events}
        if a=="全部消息": self.filter=None
        elif a in names: self.filter=None if self.filter==a else a
        else: return
        self._fill_table()
        if self._visible(): self.message_table.selectRow(0)
    def _row_changed(self):
        r=self.message_table.currentRow(); it=self.message_table.item(r,0) if r>=0 else None
        if it is not None: self.select_event(it.data(Qt.ItemDataRole.UserRole))
    def select_event(self,idx):
        ev=self.report.event(idx) if self.report else None
        if ev is None: return
        self.selected=ev; self._fill_readings(ev); self._fill_fields(ev); self._fill_hex(ev)
    def _fill_readings(self,ev):
        rows=[]
        if ev.integrity!="pass":
            for g in ev.gaps or [ev.integrity]: rows.append(("完整性问题",str(g),""))
        elif not ev.modeled: rows.append(("业务摘要","仅结构解码，本消息类型暂无业务读数；见字段明细/原始字节",""))
        for o in ev.observations:
            if o.authority!="core" or (not o.prominent and o.group not in ("alarm","readings","extensions")): continue
            raw=o.raw_hex or (str(o.raw_value) if o.raw_value is not None else ""); rows.append((o.label,o.display,raw))
        for b in self.report.candidates_for(ev):
            for o in b.observations: rows.append((o.label+"（参考候选）",o.display+"  ·  不是核心标准事实",o.raw_hex))
        if ev.kind=="ack.general":
            for r in self.report.relations:
                if r.response_event==ev.id: rows.insert(0,("字段匹配",r.label,"只证明协议字段指向请求"))
        self.readings_table.setRowCount(len(rows))
        for r,(a,b,c) in enumerate(rows):
            self.readings_table.setItem(r,0,item(a,bold=True)); self.readings_table.setItem(r,1,item(b,tip=b)); self.readings_table.setItem(r,2,item(c))
        self.readings_table.resizeColumnToContents(0)
    def _fill_fields(self,ev):
        frame=self.report.frames.get(ev.frame_index); rows=[]
        if frame:
            def walk(fs,d=0):
                for f in fs:
                    val=f.value if f.value is not None else f.raw.hex(" ").upper(); off=("线上@0x%X"%f.wire_offset if f.wire_offset is not None else ("@0x%X"%f.offset if f.offset is not None else "")); rows.append(("  "*d+f.name,str(val)[:240],off)); walk(f.children,d+1)
            walk(frame.fields)
        self.fields_table.setRowCount(len(rows))
        for r,(a,b,c) in enumerate(rows): self.fields_table.setItem(r,0,item(a)); self.fields_table.setItem(r,1,item(b,tip=b)); self.fields_table.setItem(r,2,item(c))
    def _fill_hex(self,ev):
        frame=self.report.frames.get(ev.frame_index)
        if not frame: self.hex_view.setPlainText(""); return
        def dump(data):
            out=[]
            for off in range(0,len(data),16):
                ch=data[off:off+16]; hx=" ".join(f"{b:02X}" for b in ch); asc="".join(chr(b) if 32<=b<127 else "." for b in ch); out.append(f"{off:08X}  {hx:<47}  |{asc}|")
            return "\n".join(out)
        t=f"原始线上字节（{len(frame.raw)} B）\n{dump(frame.raw)}\n"
        if frame.decoded and frame.decoded!=frame.raw[1:-1]: t+=f"\n去转义后字节（{len(frame.decoded)} B）\n{dump(frame.decoded)}\n"
        self.hex_view.setPlainText(t)
    def _reading_changed(self):
        r=self.readings_table.currentRow()
        if r>=0: self._status(f"已选读数：{self.readings_table.item(r,0).text()} = {self.readings_table.item(r,1).text()[:100]}")
    def toggle_paste(self):
        self.paste_panel.setVisible(not self.paste_panel.isVisible())
        if self.paste_panel.isVisible(): self.paste_edit.setFocus()
    def copy_summary(self):
        if self.report and self.summary_text:
            QApplication.clipboard().setText(self.summary_text); self._status(f"已复制摘要 · {len(self.summary_text)} 字符 · 不含字段墙/原始字节转储；仍可能含设备标识与位置")
    def export_summary(self):
        if not self.report: return
        path,_=QFileDialog.getSaveFileName(self,"导出摘要","核对摘要.txt","文本 (*.txt)")
        if path: open(path,"w",encoding="utf-8").write(self.summary_text); self._status("已导出摘要")
    def export_json(self):
        if not self.report: return
        path,_=QFileDialog.getSaveFileName(self,"导出核对结果","核对结果.json","JSON (*.json)")
        if not path: return
        r=self.report; obj={"tool":{"name":APP_NAME,"version":VERSION,"stage":PRODUCT_STAGE},"source":{"name":r.source_name,"size":r.original_size,"format":r.input_format,"meta":r.format_meta,"snapshot":r.snapshot},"headline":r.headline,"coverage":r.coverage,"events":[{"index":e.frame_index,"kind":e.kind,"label":e.label,"message_id":e.message_id,"direction":e.direction,"integrity":e.integrity,"modeled":e.modeled,"header_serial":e.header_serial,"origin":e.origin,"readings":[o.to_dict() for o in e.observations]} for e in r.events],"relations":[x.to_dict() for x in r.relations],"unknown_groups":[{"code":g["code"],"label":g["label"],"count":g["count"]} for g in r.unknown_groups]}
        open(path,"w",encoding="utf-8").write(json.dumps(obj,ensure_ascii=False,indent=2)+"\n"); self._status("已导出核对结果 JSON（含读数原值，请按组织规定处理）")
def create_application(argv=None):
    os.environ.setdefault("QT_QPA_PLATFORM","windows" if sys.platform=="win32" else "offscreen"); app=QApplication.instance() or QApplication(argv or sys.argv[:1])
    try:
        if not QFontDatabase.families():
            for name in ("msyh.ttc","msyhbd.ttc","consola.ttf","consolab.ttf","segoeui.ttf","seguisym.ttf","simsun.ttc"):
                windir=os.environ.get("WINDIR") or os.environ.get("SystemRoot") or ""
                p=os.path.join(windir,"Fonts",name) if windir else ""
                if os.path.isfile(p): QFontDatabase.addApplicationFont(p)
    except Exception: pass
    app.setStyle("Fusion"); app.setStyleSheet(STYLE); return app
def main(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if "--smoke" in argv:
        os.environ.setdefault("QT_QPA_PLATFORM","offscreen"); app=create_application([sys.argv[0]]); w=WorkbenchWindow(app); w.show(); assert w.analyze_text("打开后合成核对样例见下方，不参与业务判定") or True
        from ..samples import sample_legacy_log
        assert w.analyze_text(sample_legacy_log()); app.processEvents(); assert w.report is not None and w.message_table.rowCount()==1 and VERSION=="0.9.1"; print("compact workbench smoke OK"); w.close(); return 0
    app=create_application(); w=WorkbenchWindow(app); w.show(); return app.exec()
if __name__=="__main__": raise SystemExit(main())
