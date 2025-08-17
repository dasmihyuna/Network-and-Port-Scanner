import sys
import socket
import ipaddress
from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QPushButton, QTableWidget, 
    QTableWidgetItem, QHeaderView, QMessageBox, QLabel
)
from PyQt5.QtCore import QThread, pyqtSignal
from scapy.all import ARP, Ether, srp
from concurrent.futures import ThreadPoolExecutor
from mac_vendor_lookup import MacLookup


class ScannerThread(QThread):
    device_found = pyqtSignal(str, str)  # IP, MAC
    device_scanned = pyqtSignal(str, str, str, list)  # IP, MAC, Vendor, open ports
    scan_finished = pyqtSignal()

    def __init__(self):
        super().__init__()
        self._stop_flag = False
        self.mac_lookup = MacLookup()

    def get_local_network(self):
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
        network = ipaddress.IPv4Network(local_ip + '/24', strict=False)
        return str(network)

    def discover_hosts(self, network_range):
        arp = ARP(pdst=network_range)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp
        result = srp(packet, timeout=1, verbose=False)[0]  # faster timeout
        devices = [{'ip': r.psrc, 'mac': r.hwsrc} for _, r in result]
        for d in devices:
            self.device_found.emit(d['ip'], d['mac'])
        return devices

    def scan_single_port(self, ip, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.2)
            if sock.connect_ex((ip, port)) == 0:
                return port
        except:
            pass
        finally:
            sock.close()
        return None

    def scan_device(self, device, start_port, end_port):
        if self._stop_flag:
            return device['ip'], device['mac'], "Unknown", []
        with ThreadPoolExecutor(100) as executor:
            results = executor.map(lambda p: self.scan_single_port(device['ip'], p), range(start_port, end_port + 1))
        open_ports = [p for p in results if p]

        # Vendor lookup
        try:
            vendor = self.mac_lookup.lookup(device['mac'])
        except Exception:
            vendor = "Unknown"

        return device['ip'], device['mac'], vendor, open_ports

    def run(self):
        network = self.get_local_network()
        devices = self.discover_hosts(network)
        start_port = 1
        end_port = 1024

        with ThreadPoolExecutor(len(devices) or 1) as executor:
            futures = [executor.submit(self.scan_device, dev, start_port, end_port) for dev in devices]

            for future in futures:
                if self._stop_flag:
                    break
                ip, mac, vendor, ports = future.result()
                self.device_scanned.emit(ip, mac, vendor, ports)

        self.scan_finished.emit()

    def stop(self):
        self._stop_flag = True


class ScannerGUI(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Network & Port Scanner with Vendor Lookup")
        self.resize(900, 500)
        self.setup_ui()
        self.scanner_thread = None

    def setup_ui(self):
        layout = QVBoxLayout()

        self.status_label = QLabel("Idle")
        layout.addWidget(self.status_label)

        self.scan_btn = QPushButton("Start Scan")
        self.scan_btn.clicked.connect(self.start_scan)
        layout.addWidget(self.scan_btn)

        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["IP Address", "MAC Address", "Vendor", "Open Ports"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.table)

        self.setLayout(layout)

    def start_scan(self):
        if self.scanner_thread and self.scanner_thread.isRunning():
            QMessageBox.warning(self, "Scan running", "Scan is already running!")
            return

        self.table.setRowCount(0)
        self.scan_btn.setEnabled(False)
        self.status_label.setText("Scanning... please wait")

        self.scanner_thread = ScannerThread()
        self.scanner_thread.device_found.connect(self.on_device_found)
        self.scanner_thread.device_scanned.connect(self.on_device_scanned)
        self.scanner_thread.scan_finished.connect(self.on_scan_finished)
        self.scanner_thread.start()

    def on_device_found(self, ip, mac):
        self.status_label.setText(f"Discovered {ip}")

    def on_device_scanned(self, ip, mac, vendor, ports):
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(ip))
        self.table.setItem(row, 1, QTableWidgetItem(mac))
        self.table.setItem(row, 2, QTableWidgetItem(vendor))
        ports_text = ", ".join(str(p) for p in ports) if ports else "No open ports"
        self.table.setItem(row, 3, QTableWidgetItem(ports_text))

    def on_scan_finished(self):
        self.scan_btn.setEnabled(True)
        self.status_label.setText("Scan finished!")
        QMessageBox.information(self, "Scan Complete", "Network scan is finished.")

    def closeEvent(self, event):
        if self.scanner_thread and self.scanner_thread.isRunning():
            self.scanner_thread.stop()
            self.scanner_thread.wait()
        event.accept()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = ScannerGUI()
    window.show()
    sys.exit(app.exec_())
