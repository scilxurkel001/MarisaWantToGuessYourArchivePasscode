"""Qt interface. All discovery and recovery work runs outside the GUI thread."""

from __future__ import annotations

import sys
import threading
from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from .recovery import (
    ARCHIVE_MODES,
    Cancelled,
    Search,
    discover,
    recover_cpu,
    recover_gpu,
)


class Worker(QThread):
    message = Signal(str)
    progress = Signal(object, object)  # Python integers may exceed Qt's 32/64-bit range.
    result = Signal(object)
    failed = Signal(str)

    def __init__(self, operation, parent=None):
        super().__init__(parent)
        self.operation = operation
        self.stop = threading.Event()

    def run(self):
        try:
            self.result.emit(self.operation(self.stop, self.message.emit, self.progress.emit))
        except Cancelled:
            self.message.emit("Cancelled.")
        except Exception as error:  # noqa: BLE001 -- report worker failures without killing Qt
            self.failed.emit(f"{type(error).__name__}: {error}")


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.closing = False
        self.setWindowTitle("Marisa · Archive password recovery")
        self.resize(880, 850)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(24, 20, 24, 20)
        title = QLabel("Marisa / Archive recovery")
        title.setObjectName("title")
        layout.addWidget(title)
        layout.addWidget(QLabel("Local-only · Dictionary first · ZIP / RAR / 7Z / TAR"))

        self.settings = QWidget()
        settings_layout = QVBoxLayout(self.settings)
        settings_layout.setContentsMargins(0, 12, 0, 0)
        files = QGroupBox("01  Archive & dictionary")
        form = QFormLayout(files)
        self.archive = self.path_field(
            form, "Archive",
            "Archives (*.zip *.rar *.7z *.tar *.tar.* *.tgz *.tbz2 *.txz *.tzst *.tlz4)")
        self.dictionary = self.path_field(form, "Dictionary (optional)", "Text files (*.txt);;All files (*)")
        note = QLabel("UTF-8 dictionary, one complete password per line.\n"
                      "Dictionary entries ignore length and character-set filters.")
        note.setWordWrap(True)
        form.addRow(note)
        settings_layout.addWidget(files)

        hardware = QGroupBox("02  Compute engine")
        form = QFormLayout(hardware)
        self.backend = QComboBox()
        self.backend.addItems(["CPU", "CUDA", "OpenCL"])
        form.addRow("Acceleration backend", self.backend)
        self.hashcat = self.path_field(form, "Hashcat executable", "Executables (*.exe);;All files (*)")
        self.hashcat.setPlaceholderText("Blank: hashcat folder next to the app, then PATH")
        device_row = QWidget()
        device_layout = QHBoxLayout(device_row)
        device_layout.setContentsMargins(0, 0, 0, 0)
        self.device = QComboBox()
        self.scan = QPushButton("Detect GPUs")
        self.scan.clicked.connect(self.detect)
        device_layout.addWidget(self.device, 1)
        device_layout.addWidget(self.scan)
        form.addRow("Installed GPU model", device_row)
        self.automatic_hash = QCheckBox("Extract archive hash automatically (GPU only)")
        self.automatic_hash.setChecked(True)
        form.addRow(self.automatic_hash)
        self.sevenzip = self.path_field(form, "7z2hashcat executable", "Executables (*.exe)")
        self.john = self.path_field(
            form, "John extractor script / executable", "Extractors (*.py *.exe);;All files (*)",
            allow_directory=True)
        self.sevenzip.setPlaceholderText("Blank: assets/7z2hashcat next to the app")
        self.john.setPlaceholderText("Blank: assets/john-bleeding-jumbo next to the app")
        self.hash_file = self.path_field(form, "Archive hash (GPU only)", "Hash files (*.hash *.txt);;All files (*)")
        self.mode = QComboBox()
        for number, name in ARCHIVE_MODES.items():
            self.mode.addItem(f"{number} · {name}", number)
        form.addRow("Hash mode (GPU only)", self.mode)
        note = QLabel("GPU requires Hashcat + drivers. Automatic mode selects the hash mode.\n"
                  "7Z uses 7z2hashcat.exe; ZIP/RAR uses a compatible Python script or "
                  "compiled zip2john/rar2john. The bundled John source tree needs a build.\n"
                  "7Z with Zstandard/LZ4 compression requires CPU recovery; Hashcat cannot "
                  "verify it. TAR has no password protection.\n"
                  "Disable automatic extraction to supply a hash and mode manually.")
        note.setWordWrap(True)
        form.addRow(note)
        settings_layout.addWidget(hardware)

        pattern = QGroupBox("03  Password search")
        form = QFormLayout(pattern)
        self.brute = QCheckBox("Exhaustive search after dictionary")
        self.brute.setChecked(True)
        form.addRow(self.brute)
        self.length = QSpinBox()
        self.length.setRange(1, 64)
        self.length.setValue(4)
        form.addRow("Exact password length", self.length)
        self.charsets = []
        row = QWidget()
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        for name, checked in (("a–z", True), ("A–Z", False), ("0–9", True),
                              ("ASCII symbols + space", False), ("UTF-8", False)):
            checkbox = QCheckBox(name)
            checkbox.setChecked(checked)
            checkbox.toggled.connect(self.update_estimate)
            self.charsets.append(checkbox)
            row_layout.addWidget(checkbox)
        form.addRow("Allowed characters", row)
        self.unicode_chars = QLineEdit()
        self.unicode_chars.setPlaceholderText("Enter exact extra characters, e.g. éñあ猫")
        self.unicode_chars.setEnabled(False)
        self.charsets[-1].toggled.connect(self.unicode_chars.setEnabled)
        form.addRow("Unicode alphabet", self.unicode_chars)
        self.starting_check, self.starting_password = self.bound_field(
            form, "Starting password to guess")
        self.ending_check, self.ending_password = self.bound_field(
            form, "Ending password to guess")
        note = QLabel("Inclusive bounds for exhaustive search only. Blank means first/last.\n"
                      "Order: a–z, A–Z, 0–9, symbols, then entered Unicode characters; "
                      "the rightmost character changes first.")
        note.setWordWrap(True)
        form.addRow(note)
        self.estimate = QLabel()
        self.estimate.setWordWrap(True)
        form.addRow(self.estimate)
        settings_layout.addWidget(pattern)
        self.authorized = QCheckBox("I own this archive or have permission to recover its password.")
        settings_layout.addWidget(self.authorized)
        layout.addWidget(self.settings)

        controls = QHBoxLayout()
        self.start = QPushButton("Start recovery")
        self.start.setObjectName("primary")
        self.start.clicked.connect(self.begin)
        self.cancel = QPushButton("Cancel")
        self.cancel.setEnabled(False)
        self.cancel.clicked.connect(self.stop)
        controls.addWidget(self.start)
        controls.addWidget(self.cancel)
        layout.addLayout(controls)
        self.progress = QProgressBar()
        self.progress.setRange(0, 10000)
        self.progress.setValue(0)
        self.progress.setTextVisible(True)
        self.progress.setMinimumHeight(22)
        layout.addWidget(self.progress)
        self.progress_counts = QLabel("0 / — passwords enumerated")
        layout.addWidget(self.progress_counts)
        self.password = QLineEdit()
        self.password.setReadOnly(True)
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("Recovered password appears here")
        layout.addWidget(self.password)
        reveal = QCheckBox("Show recovered password")
        reveal.toggled.connect(lambda checked: self.password.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password))
        layout.addWidget(reveal)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(300)
        self.log.setMinimumHeight(120)
        layout.addWidget(self.log)
        scroll.setWidget(content)
        self.setCentralWidget(scroll)
        self.backend.currentTextChanged.connect(self.backend_changed)
        self.automatic_hash.toggled.connect(self.hash_settings_changed)
        self.hashcat.textChanged.connect(self.device.clear)
        for field in (self.starting_password, self.ending_password, self.unicode_chars):
            field.textChanged.connect(self.update_estimate)
        for checkbox in (self.starting_check, self.ending_check, self.brute):
            checkbox.toggled.connect(self.update_estimate)
        self.length.valueChanged.connect(self.update_estimate)
        self.backend_changed()
        self.update_estimate()

    def path_field(self, form, label, file_filter, allow_directory=False):
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        edit = QLineEdit()
        button = QPushButton("Browse…")

        def browse():
            path, _ = QFileDialog.getOpenFileName(self, label, "", file_filter)
            if path:
                edit.setText(path)

        button.clicked.connect(browse)
        layout.addWidget(edit, 1)
        layout.addWidget(button)
        if allow_directory:
            folder = QPushButton("Folder…")

            def browse_directory():
                path = QFileDialog.getExistingDirectory(self, label)
                if path:
                    edit.setText(path)

            folder.clicked.connect(browse_directory)
            layout.addWidget(folder)
        form.addRow(label, row)
        return edit

    def bound_field(self, form, name):
        checkbox, edit = QCheckBox(name), QLineEdit()
        edit.setEnabled(False)
        checkbox.toggled.connect(edit.setEnabled)
        form.addRow(checkbox, edit)
        return checkbox, edit

    def search(self):
        return Search(
            length=self.length.value(),
            lowercase=self.charsets[0].isChecked(), uppercase=self.charsets[1].isChecked(),
            digits=self.charsets[2].isChecked(), symbols=self.charsets[3].isChecked(),
            unicode=self.charsets[4].isChecked(), unicode_chars=self.unicode_chars.text(),
            starting_password=(self.starting_password.text()
                               if self.starting_check.isChecked() else ""),
            ending_password=(self.ending_password.text()
                             if self.ending_check.isChecked() else ""),
            dictionary=Path(self.dictionary.text()).resolve() if self.dictionary.text() else None,
            brute_force=self.brute.isChecked(),
        )

    def update_estimate(self):
        if not hasattr(self, "estimate"):
            return
        search = self.search()
        try:
            search.validate()
            self.estimate.setText(f"Exhaustive search: {search.keyspace:,} candidates · "
                                  f"{len(search.alphabet)} allowed characters. "
                                  "Large search spaces may take years; recovery is not guaranteed.")
        except ValueError as error:
            self.estimate.setText(str(error))

    def backend_changed(self):
        gpu = self.backend.currentText() != "CPU"
        self.device.clear()
        for widget in (self.hashcat, self.device, self.scan, self.automatic_hash):
            widget.setEnabled(gpu)
        self.hash_settings_changed()

    def hash_settings_changed(self):
        gpu = self.backend.currentText() != "CPU"
        automatic = self.automatic_hash.isChecked()
        # Disable entire path rows, including their browse buttons.
        for field in (self.sevenzip, self.john):
            row = field.parentWidget()
            if row is not None:
                row.setEnabled(gpu and automatic)
        manual_row = self.hash_file.parentWidget()
        if manual_row is not None:
            manual_row.setEnabled(gpu and not automatic)
        self.mode.setEnabled(gpu and not automatic)

    def launch_worker(self, operation, result):
        self.settings.setEnabled(False)
        self.start.setEnabled(False)
        self.cancel.setEnabled(True)
        self.progress.setRange(0, 0)
        self.progress_counts.setText("Preparing…")
        self.worker = Worker(operation, self)
        self.worker.message.connect(self.log.appendPlainText)
        self.worker.progress.connect(self.update_progress)
        self.worker.failed.connect(self.failure)
        self.worker.result.connect(result)
        self.worker.finished.connect(self.finished)
        self.worker.start()

    def detect(self):
        engine, backend = self.hashcat.text().strip(), self.backend.currentText()
        self.launch_worker(lambda stop, report, progress: discover(engine, backend, stop),
                           self.devices_found)

    def update_progress(self, done, total):
        total = max(0, total)
        done = max(0, min(done, total))
        self.progress.setRange(0, 10000)
        value = done * 10000 // total if total else 10000
        self.progress.setValue(value)
        self.progress.setFormat(f"{value / 100:.2f}%")
        self.progress_counts.setText(f"{done:,} / {total:,} passwords enumerated")

    def devices_found(self, devices):
        self.device.clear()
        for device in devices:
            self.device.addItem(f"{device.name} (device {device.id})", device.id)
        self.log.appendPlainText(f"Found {len(devices)} GPU device(s).")

    def begin(self):
        try:
            if not self.authorized.isChecked():
                raise ValueError("Confirm that you are authorized to recover this archive.")
            archive = Path(self.archive.text()).resolve()
            if not self.archive.text() or not archive.is_file():
                raise ValueError("Select an existing archive.")
            search = self.search()
            search.validate()
            if (search.brute_force and search.keyspace > 100_000_000
                    and QMessageBox.question(
                        self, "Large search space", f"Search {search.keyspace:,} candidates? "
                        "This may be impractical.") != QMessageBox.StandardButton.Yes):
                return
            backend = self.backend.currentText()
            if backend == "CPU":
                operation = lambda stop, report, progress: recover_cpu(
                    archive, search, stop, report, progress=progress)
            else:
                device_id = self.device.currentData()
                if device_id is None:
                    raise ValueError("Detect and select an installed GPU first.")
                automatic = self.automatic_hash.isChecked()
                if not automatic and (not self.hash_file.text()
                                      or not Path(self.hash_file.text()).is_file()):
                    raise ValueError("Choose the matching raw archive hash file for GPU recovery.")
                engine = self.hashcat.text().strip()
                hash_file = None if automatic else Path(self.hash_file.text()).resolve()
                mode = None if automatic else self.mode.currentData()
                sevenzip, john = self.sevenzip.text().strip(), self.john.text().strip()
                operation = lambda stop, report, progress: recover_gpu(
                    archive, search, engine, backend, device_id, hash_file, mode, stop, report,
                    sevenzip=sevenzip, john=john, progress=progress)
            self.password.clear()
            self.launch_worker(operation, self.recovered)
        except (ValueError, OSError) as error:
            self.failure(str(error))

    def recovered(self, password):
        if password is None:
            self.log.appendPlainText("Search exhausted. No password found in the configured candidates.")
        else:
            self.password.setText(password)
            self.log.appendPlainText("Password recovered and verified against the archive.")

    def failure(self, message):
        self.log.appendPlainText(message)

    def stop(self):
        if self.worker:
            self.worker.stop.set()
            self.cancel.setEnabled(False)
            self.log.appendPlainText("Stopping… current archive verification may need to finish.")

    def finished(self):
        worker = self.worker
        self.worker = None
        if worker:
            worker.deleteLater()
        self.settings.setEnabled(True)
        self.start.setEnabled(True)
        self.cancel.setEnabled(False)
        # Retain the final measured ratio, including early success and cancellation.
        if self.progress.maximum() == 0:
            self.progress.setRange(0, 10000)
            self.progress.setValue(0)
            self.progress.setFormat("%p%")
            self.progress_counts.setText("No enumeration progress reported.")
        if self.closing:
            self.close()

    def closeEvent(self, event: QCloseEvent):
        if self.worker is not None:
            self.closing = True
            self.stop()
            event.ignore()
        else:
            event.accept()


def launch():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet("""
        QWidget { font-family: 'Segoe UI'; font-size: 13px; }
        QMainWindow, QScrollArea { background: #101820; }
        QWidget { background-color: #18232d; color: #e4edf4; }
        QLabel#title { font-size: 25px; font-weight: 650; color: #86e3bd; }
        QGroupBox { border: 1px solid #344857; border-radius: 8px;
                    margin-top: 12px; padding: 16px 10px 10px; }
        QGroupBox::title { subcontrol-origin: margin; left: 12px; color: #86e3bd; }
        QLineEdit, QComboBox, QSpinBox, QPlainTextEdit { background: #101820;
                    border: 1px solid #3a5060; border-radius: 5px; padding: 6px; }
        QPushButton { background: #2d4352; border: none; border-radius: 5px; padding: 9px 15px; }
        QPushButton:hover { background: #3b596b; }
        QPushButton#primary { background: #86e3bd; color: #101820; font-weight: bold; }
        QWidget:disabled { color: #687d8c; }
        QProgressBar { border: none; background: #101820; min-height: 22px;
                   text-align: center; }
        QProgressBar::chunk { background: #86e3bd; }
    """)
    window = Window()
    window.show()
    sys.exit(app.exec())