import sys
import os
import re
import time
import uuid
import json
import webbrowser
import requests
import dns.resolver
import dns.exception
import threading
import pandas as pd
from pathlib import Path
from PyQt5.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
                             QTableWidget, QTableWidgetItem, QLabel, QFileDialog, QMessageBox,
                             QHeaderView, QProgressBar, QStyledItemDelegate, QProgressDialog,
                             QDialog, QLineEdit, QFrame)
from PyQt5.QtCore import (Qt, QObject, QRunnable, pyqtSignal, QThreadPool, pyqtSlot, QRectF, QTimer)
from PyQt5.QtGui import QIcon, QColor, QPainter, QBrush, QPen, QPalette, QPixmap
from PyQt5.QtSvg import QSvgRenderer


# --- 资源文件 (保持不变) ---
DISPOSABLE_DOMAINS = {
    "0-mail.com", "10minutemail.com", "mailinator.com", "temp-mail.org", "guerrillamail.com",
    "yopmail.com", "throwawaymail.com", "maildrop.cc", "fakemail.net", "getnada.com"
}
FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "icloud.com",
    "protonmail.com", "zoho.com", "yandex.com", "mail.ru", "gmx.com", "live.com",
    "qq.com", "163.com", "126.com", "sina.com", "foxmail.com", "aliyun.com"
}
CHINA_DOMAINS = {
    "qq.com", "163.com", "126.com", "sina.com", "sohu.com", "foxmail.com", "aliyun.com"
}
ROLE_BASED_PREFIXES = {
    "info", "contact", "support", "sales", "admin", "hello", "service", "enquiries",
    "office", "help", "billing", "hr", "jobs", "press", "media", "marketing",
    "noreply", "unsubscribe", "abuse", "security", "postmaster", "webmaster"
}
DNSBL_PROVIDERS = [
    "zen.spamhaus.org", "bl.spamcop.net", "cbl.abuseat.org", "b.barracudacentral.org"
]

# 已知使用纯数字作为用户名的域名白名单
KNOWN_DIGIT_USERNAME_DOMAINS = {
    "qq.com", 
    "163.com", 
    "126.com"
}

# 新增：将角色前缀映射到具体部门
ROLE_TO_DEPARTMENT = {
    # 管理层 / C-Level
    "ceo": "管理层", "founder": "管理层", "owner": "管理层", "president": "管理层",
    "cto": "技术/IT", "cfo": "财务", "cmo": "市场", "coo": "运营",
    # 销售与市场
    "sales": "销售", "marketing": "市场", "business": "商务", "bd": "商务",
    "press": "市场", "media": "市场",
    # 技术与支持
    "support": "技术/支持", "it": "技术/IT", "admin": "技术/IT", "dev": "技术/IT",
    "webmaster": "技术/IT", "security": "技术/IT",
    # 人力与行政
    "hr": "人力资源", "jobs": "人力资源", "careers": "人力资源",
    "contact": "行政/通用", "info": "行政/通用", "office": "行政/通用",
    # 其他
    "billing": "财务", "abuse": "技术/IT", "postmaster": "技术/IT"
}



# --- 激活管理模块 ---
APP_NAME = "MailProVerifier"
ACTIVATION_API_URL = "https://google-maps-backend-master.netlify.app/.netlify/functions/activate"



def get_app_data_path():
    """获取程序数据存储路径，确保跨平台兼容"""
    home = Path.home()
    if sys.platform == "win32":
        return home / "AppData" / "Roaming" / APP_NAME
    elif sys.platform == "darwin":
        return home / "Library" / "Application Support" / APP_NAME
    else:
        return home / ".config" / APP_NAME

def get_machine_id():
    """获取或生成一个唯一的、持久的机器码"""
    data_path = get_app_data_path()
    data_path.mkdir(parents=True, exist_ok=True)
    id_file = data_path / "machine.id"
    
    if id_file.exists():
        return id_file.read_text()
    else:
        # 生成一个新的UUID作为机器码
        machine_id = str(uuid.uuid4())
        id_file.write_text(machine_id)
        return machine_id

def check_activation():
    """检查本地激活状态"""
    lic_file = get_app_data_path() / "license.key"
    if not lic_file.exists():
        return False, None
    try:
        data = json.loads(lic_file.read_text())
        if data.get("status") == "activated" and "license_key" in data:
            return True, data["license_key"]
    except (json.JSONDecodeError, KeyError):
        return False, None
    return False, None

def save_activation(license_key):
    """保存激活信息到本地"""
    lic_file = get_app_data_path() / "license.key"
    data = {"status": "activated", "license_key": license_key}
    lic_file.write_text(json.dumps(data))


def resource_path(relative_path):
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)


# --- 信号类 ---
class WorkerSignals(QObject):
    result_ready = pyqtSignal(int, dict)
    finished = pyqtSignal()

# 新增：用于文件导入的信号类
class ImportWorkerSignals(QObject):
    finished = pyqtSignal(list)
    error = pyqtSignal(str)
    
# --- 后台工作线程 ---
class EmailValidationWorker(QRunnable):
    def __init__(self, row, email):
        super().__init__()
        self.row = row
        self.email = email.strip()
        self.signals = WorkerSignals()
        self.email_pattern = re.compile(r"^(?:[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+)*|\"(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21\x23-\x5b\x5d-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])*\")@(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?|\[(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?|[a-zA-Z0-9-]*[a-zA-Z0-9]:(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21\x23-\x5b\x5d-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])+)\])$")
        
        # --- 修改：创建两个DNS解析器，一个国内，一个国际 ---
        self.global_resolver = dns.resolver.Resolver()
        self.global_resolver.nameservers = ['8.8.8.8', '1.1.1.1']
        self.global_resolver.timeout = 2
        self.global_resolver.lifetime = 2

        self.china_resolver = dns.resolver.Resolver()
        self.china_resolver.nameservers = ['223.5.5.5', '119.29.29.29'] # 阿里DNS, DNSPod DNS
        self.china_resolver.timeout = 2
        self.china_resolver.lifetime = 2

    def _get_resolver_for_domain(self, domain):
        """根据域名判断应该使用哪个DNS解析器"""
        if domain in CHINA_DOMAINS or domain.endswith('.cn'):
            return self.china_resolver
        return self.global_resolver

    def _check_syntax(self):
        return re.match(self.email_pattern, self.email) is not None
        
    def _get_domain(self):
        try: return self.email.split('@')[1]
        except IndexError: return None
        
    def _check_mx_records(self, domain):
        if not domain: return False
        try:
            # --- 修改：使用智能选择的解析器 ---
            resolver = self._get_resolver_for_domain(domain)
            resolver.resolve(domain, 'MX')
            return True
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
            return False
            
    def _is_disposable(self, domain): return domain in DISPOSABLE_DOMAINS
    
    def _is_free_mail(self, domain): return domain in FREE_MAIL_DOMAINS
    
    def _is_role_based(self):
        try:
            prefix = self.email.split('@')[0].lower()
            return ROLE_TO_DEPARTMENT.get(prefix, None) # 如果找到，返回部门名；否则返回None
        except IndexError:
            return None
        
    def _check_dnsbl(self, domain):
        # DNSBL查询通常针对国际服务器，所以继续使用Global DNS
        resolver = self.global_resolver 
        for provider in DNSBL_PROVIDERS:
            try:
                query = f"{domain}.{provider}"
                resolver.resolve(query, 'A')
                return True
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
                continue
        return False
    
    def _is_suspicious_pattern(self):
        """
        新增了白名单逻辑，以避免误判QQ等邮箱
        """
        try:
            local_part, domain = self.email.split('@', 1)
            
            # --- 核心修改点：白名单检查 ---
            # 如果域名在我们的数字账号白名单中，则直接跳过所有可疑模式检查
            if domain in KNOWN_DIGIT_USERNAME_DOMAINS:
                return False, ""
            # --- 修改结束 ---

            # 规则1: 本地部分是否过长
            if len(local_part) > 35: 
                return True, "本地部分过长"

            # 规则2: 数字占比是否过高 (超过70%)
            digits = sum(c.isdigit() for c in local_part)
            if len(local_part) > 10 and (digits / len(local_part)) > 0.7: 
                return True, "数字占比过高"
            
            # 规则3: 是否包含6个或更多连续的数字
            if re.search(r'\d{6,}', local_part): 
                return True, "包含长串连续数字"
                
        except (IndexError, ZeroDivisionError, ValueError):
            return False, ""
            
        return False, ""
    
    @pyqtSlot()
    def run(self):
        result = {"status": "无效", "category": "未知", "score": 0, "notes": ""}
        if not self._check_syntax():
            result["notes"] = "语法格式错误"
            self.signals.result_ready.emit(self.row, result)
            self.signals.finished.emit()
            return
        domain = self._get_domain()
        if not domain:
            result["notes"] = "无法提取域名"
            self.signals.result_ready.emit(self.row, result)
            self.signals.finished.emit()
            return
        result["score"] += 20
        if self._is_disposable(domain):
            result["notes"] = "一次性/临时邮箱"
            result["category"] = "一次性"
            result["score"] = 0
            self.signals.result_ready.emit(self.row, result)
            self.signals.finished.emit()
            return
        has_mx = self._check_mx_records(domain)
        if not has_mx:
            result["notes"] = "域名不存在或无MX记录"
            self.signals.result_ready.emit(self.row, result)
            self.signals.finished.emit()
            return
            
        # --- 核心修改点：在判断为技术有效后，立即进行模式检查 ---
        is_suspicious, reason = self._is_suspicious_pattern()
        if is_suspicious:
            result["status"] = "风险"
            result["category"] = "企业型" # 仍然是企业域，但价值低
            result["score"] = 15 # 给一个非常低的分数
            result["notes"] = f"疑似系统生成 ({reason})"
            self.signals.result_ready.emit(self.row, result)
            self.signals.finished.emit()
            return
        # --- 修改结束 ---

        result["score"] += 50
        result["status"] = "有效"
        result["notes"] = "语法正确, MX记录存在"
        is_free = self._is_free_mail(domain)
        department = self._is_role_based()
        is_blacklisted = self._check_dnsbl(domain)
        if department: # 修改：判断是否获取到部门
            result["category"] = f"通用型 ({department})" # 修改：更新分类使其更具体
            result["score"] -= 15
            result["notes"] += f", 角色邮箱({department})"
        elif is_free:
            result["category"] = "个人型"
            result["score"] -= 10
            result["notes"] += ", 免费邮箱"
        else:
            result["category"] = "企业型"
            result["score"] += 30
        if is_blacklisted:
            result["status"] = "风险"
            result["score"] -= 40
            result["notes"] += ", 域名可能在黑名单中"
        result["score"] = max(0, min(100, result["score"]))
        self.signals.result_ready.emit(self.row, result)
        self.signals.finished.emit()


# 新增：文件导入工作线程
class FileImportWorker(QRunnable):
    def __init__(self, file_path):
        super().__init__()
        self.file_path = file_path
        self.signals = ImportWorkerSignals()

    @pyqtSlot()
    def run(self):
        try:
            file_path = self.file_path
            if file_path.lower().endswith('.csv'):
                df = pd.read_csv(file_path, header=None, dtype=str)
            elif file_path.lower().endswith('.txt'):
                df = pd.read_csv(file_path, header=None, dtype=str, sep='[,\s]+', engine='python')
            else:
                df = pd.read_excel(file_path, header=None, dtype=str)
            
            all_emails = set(df.values.flatten())
            emails_to_process = sorted([str(e).strip() for e in all_emails if pd.notna(e) and '@' in str(e)])
            self.signals.finished.emit(emails_to_process)
        except Exception as e:
            self.signals.error.emit(f"无法读取文件: {e}")

# # 这个线程的作用是快速地将所有验证任务提交到线程池，而不会阻塞UI线程
class TaskSubmitter(QRunnable):
    def __init__(self, parent_app):
        # 关键：super().__init__() 必须这样调用，不带任何参数
        super().__init__()  
        self.app = parent_app

    @pyqtSlot()
    def run(self):
        # (这部分代码来自您上一个版本，是正确的)
        # 移除了之前引起错误的 settings = ... 这一行
        for row, email in enumerate(self.app.emails_to_process):
            if not self.app.is_running:
                break
            # 注意：这里我们复用 EmailValidationWorker
            worker = EmailValidationWorker(row, email)
            worker.signals.result_ready.connect(self.app.update_result)
            self.app.thread_pool.start(worker)

# --- 表格可视化委托 (保持不变) ---
class VisualDelegate(QStyledItemDelegate):
    # ... (此部分代码完全不变) ...
    def __init__(self, parent=None):
        super().__init__(parent)
        self.status_colors = {
            "有效": QColor("#10B981"), "无效": QColor("#EF4444"), "风险": QColor("#F59E0B"),
        }
        self.category_colors = {
            "企业型": QColor("#3B82F6"), "个人型": QColor("#6366F1"), "通用型": QColor("#8B5CF6"),
            "一次性": QColor("#6B7280"), "未知": QColor("#9CA3AF"),
        }

    def paint(self, painter, option, index):
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        col = index.column()
        data = index.data(Qt.DisplayRole)
        if col == 1 or col == 2:
            color_map = self.status_colors if col == 1 else self.category_colors
            bg_color = color_map.get(data, QColor("#E5E7EB"))
            rect = option.rect.adjusted(4, 6, -4, -6)
            painter.setBrush(QBrush(bg_color))
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(rect, rect.height() / 2, rect.height() / 2)
            text_color = QColor("#FFFFFF")
            painter.setPen(QPen(text_color))
            painter.drawText(rect, Qt.AlignCenter, data)
        elif col == 3:
            try:
                score = int(data)
                bg_rect = option.rect.adjusted(5, 8, -5, -8)
                painter.setBrush(QBrush(QColor("#E5E7EB")))
                painter.setPen(Qt.NoPen)
                painter.drawRoundedRect(bg_rect, 4, 4)
                fg_color = QColor.fromHslF(max(0, (score - 20) / 80) * 0.33, 0.7, 0.5)
                fg_width = bg_rect.width() * (score / 100.0)
                fg_rect = QRectF(bg_rect.x(), bg_rect.y(), fg_width, bg_rect.height())
                painter.setBrush(QBrush(fg_color))
                painter.drawRoundedRect(fg_rect, 4, 4)
                painter.setPen(QPen(QColor("#FFFFFF") if score > 30 else QColor("#1F2937")))
                painter.drawText(bg_rect, Qt.AlignCenter, f"{score}")
            except (ValueError, TypeError):
                super().paint(painter, option, index)
        else:
            super().paint(painter, option, index)
        painter.restore()



# --- 现代化UI主程序 (V3.8 - 新增手动添加功能) ---
class EmailValidatorAppModern(QWidget):
    def __init__(self):
        super().__init__()
        self.emails_to_process = []
        self.is_running = False
        self.is_activated = False # 存储激活状态
        self.thread_pool = QThreadPool()
        self.thread_pool.setMaxThreadCount(20) 
        self.total_count = 0
        self.processed_count = 0
        self.valid_count = 0
        self.invalid_count = 0
        self.risky_count = 0

        self.start_time = None
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self._update_elapsed_time_display)
        
        # 主题管理状态
        self.current_theme = 'dark'
        
        self.init_ui()
        self.apply_stylesheet() # 统一调用此方法应用样式

        self._check_and_apply_activation() # 在UI完全初始化后，检查激活状态并更新界面

    
    def _check_and_apply_activation(self):
        is_activated, license_key = check_activation()
        if is_activated:
            try:
                validate_url = "https://google-maps-backend-master.netlify.app/.netlify/functions/validate"
                payload = {"licenseKey": license_key, "machineId": get_machine_id()}
                response = requests.post(validate_url, json=payload, timeout=5)
                if response.status_code != 200 or not response.json().get("success"):
                    is_activated = False
                    lic_file = get_app_data_path() / "license.key"
                    if lic_file.exists():
                        lic_file.unlink()
                    print("在线验证失败，本地激活文件已移除。")
            except requests.RequestException:
                print("网络连接失败，跳过在线激活验证。")
                pass 
        self.is_activated = is_activated
        self._update_ui_for_activation_status()


    def _update_ui_for_activation_status(self):
        if self.is_activated:
            self.activation_status_label.hide()
            self.show_activation_dialog_btn.hide()
            self.manual_add_input.show() # 显示手动添加
            self.manual_add_btn.show()   # 显示手动添加
            self.import_btn.show()
            self.start_btn.show()
            self.stop_btn.show()
            self.export_btn.setEnabled(self.total_count > 0)
            self.clear_btn.setEnabled(self.total_count > 0)
            self.export_btn.setEnabled(self.total_count > 0)
        else:
            self.activation_status_label.show()
            self.show_activation_dialog_btn.show()
            self.manual_add_input.hide() # 隐藏手动添加
            self.manual_add_btn.hide()   # 隐藏手动添加
            self.import_btn.hide()
            self.start_btn.hide()
            self.stop_btn.hide()
            self.export_btn.setEnabled(False)
            self.clear_btn.setEnabled(False)
            self.export_btn.setEnabled(False)

        

    def _show_activation_dialog(self):
        activation_dialog = ActivationDialog(theme=self.current_theme, parent=self)
        if activation_dialog.exec_() == QDialog.Accepted:
            self._check_and_apply_activation()




    def get_stylesheet(self, theme='dark'):
        """根据主题名称返回对应的QSS样式字符串"""
        shared_lineedit_style = """
            QLineEdit { 
                padding: 10px; font-size: 14px; border-radius: 6px; 
            }
            QLineEdit:focus { border: 1px solid #3B82F6; }
        """
        """根据主题名称返回对应的QSS样式字符串"""
        if theme == 'light':
            # 亮色主题
            return """
                #mainWidget { background-color: #F9FAFB; }
                QLabel { color: #1F2937; font-family: "Segoe UI", "Roboto", sans-serif; }
                #titleLabel { font-size: 18px; font-weight: bold; color: #111827; }
                #statCard { background-color: #FFFFFF; border-radius: 8px; border: 1px solid #E5E7EB; }
                .statValueLabel { font-size: 26px; font-weight: bold; color: #111827; }
                .statTitleLabel { font-size: 12px; color: #6B7280; }
                QPushButton { font-family: "Segoe UI", sans-serif; font-size: 14px; font-weight: bold; color: #FFFFFF; border: none; border-radius: 6px; padding: 10px 16px; min-height: 20px; }
                QPushButton:hover { opacity: 0.9; }
                #importBtn { background-color: #3B82F6; } #importBtn:hover { background-color: #2563EB; }
                #startBtn { background-color: #10B981; } #startBtn:hover { background-color: #059669; }
                #stopBtn { background-color: #EF4444; } #stopBtn:hover { background-color: #DC2626; }
                #exportBtn { background-color: #6366F1; } #exportBtn:hover { background-color: #4F46E5; }
                #themeBtn { background-color: #9CA3AF; } #themeBtn:hover { background-color: #6B7280; }
                QPushButton:disabled { background-color: #D1D5DB; color: #9CA3AF; }
                QTableWidget { background-color: #FFFFFF; color: #1F2937; border: 1px solid #E5E7EB; gridline-color: #F3F4F6; font-size: 13px; font-family: "Segoe UI", sans-serif; }
                QTableWidget::item { padding-left: 10px; border-bottom: 1px solid #F3F4F6; }
                QHeaderView::section { background-color: #F9FAFB; color: #6B7280; padding: 12px 10px; border: none; border-bottom: 1px solid #E5E7EB; font-size: 12px; font-weight: bold; text-transform: uppercase; }
                QTableCornerButton::section { background-color: #F9FAFB; border-bottom: 1px solid #E5E7EB; }
                QProgressBar { border: 1px solid #E5E7EB; border-radius: 8px; text-align: center; font-weight: bold; color: #1F2937; background-color: #F3F4F6; }
                QProgressBar::chunk { background-color: #10B981; border-radius: 7px; }
                #manualAddFrame {
                    background-color: #FFFFFF;
                    border: 1px solid #D1D5DB;
                    border-radius: 8px;
                }
                #manualAddFrame:focus-within {
                    border: 1px solid #3B82F6;
                }
                #manualAddInput {
                    background-color: transparent;
                    border: none;
                    color: #111827;
                }
                #manualAddBtn {
                    border-top-left-radius: 0px;
                    border-bottom-left-radius: 0px;
                }
            """
        else:
            # 暗色主题
            return """
                #mainWidget { background-color: #111827; }
                QLabel { color: #D1D5DB; font-family: "Segoe UI", "Roboto", sans-serif; }
                #titleLabel { font-size: 18px; font-weight: bold; color: #FFFFFF; }
                #statCard { background-color: #1F2937; border-radius: 8px; }
                .statValueLabel { font-size: 26px; font-weight: bold; color: #FFFFFF; }
                .statTitleLabel { font-size: 12px; color: #9CA3AF; }
                QPushButton { font-family: "Segoe UI", sans-serif; font-size: 14px; font-weight: bold; color: #FFFFFF; border: none; border-radius: 6px; padding: 10px 16px; min-height: 20px; }
                QPushButton:hover { opacity: 0.9; }
                #importBtn { background-color: #3B82F6; } #importBtn:hover { background-color: #2563EB; }
                #startBtn { background-color: #10B981; } #startBtn:hover { background-color: #059669; }
                #stopBtn { background-color: #EF4444; } #stopBtn:hover { background-color: #DC2626; }
                #exportBtn { background-color: #6366F1; } #exportBtn:hover { background-color: #4F46E5; }
                #themeBtn { background-color: #4B5563; } #themeBtn:hover { background-color: #374151; }
                QPushButton:disabled { background-color: #4B5563; color: #9CA3AF; }
                QTableWidget { background-color: #1F2937; color: #D1D5DB; border: none; gridline-color: #374151; font-size: 13px; font-family: "Segoe UI", sans-serif; }
                QTableWidget::item { padding-left: 10px; border-bottom: 1px solid #374151; }
                QHeaderView::section { background-color: #111827; color: #9CA3AF; padding: 12px 10px; border: none; font-size: 12px; font-weight: bold; text-transform: uppercase; }
                QTableCornerButton::section { background-color: #111827; }
                QProgressBar { border: 1px solid #374151; border-radius: 8px; text-align: center; font-weight: bold; color: #D1D5DB; background-color: #1F2937; }
                QProgressBar::chunk { background-color: #10B981; border-radius: 7px; }
                 /* --- 新增：暗色主题下的手动输入框样式 --- */
                #manualAddFrame {
                    background-color: #1F2937;
                    border: 1px solid #4B5563;
                    border-radius: 8px;
                }
                #manualAddFrame:focus-within {
                    border: 1px solid #3B82F6;
                }
                #manualAddInput {
                    background-color: transparent;
                    border: none;
                    color: #F9FAFB;
                }
                #manualAddBtn {
                    border-top-left-radius: 0px;
                    border-bottom-left-radius: 0px;
                }
            """


    def get_shared_styles(self, theme):
        """返回亮色和暗色主题共享的样式"""
        return """
            QLabel { font-family: "Segoe UI", "Roboto", sans-serif; }
            #titleLabel { font-size: 18px; font-weight: bold; }
            #statCard { border-radius: 8px; }
            .statValueLabel { font-size: 26px; font-weight: bold; }
            .statTitleLabel { font-size: 12px; }
            QPushButton { font-family: "Segoe UI", sans-serif; font-size: 14px; font-weight: bold; color: #FFFFFF; border: none; border-radius: 6px; padding: 10px 16px; min-height: 20px; }
            QPushButton:hover { opacity: 0.9; }
            #importBtn { background-color: #3B82F6; } #importBtn:hover { background-color: #2563EB; }
            #startBtn, #manualAddBtn { background-color: #10B981; } #startBtn:hover, #manualAddBtn:hover { background-color: #059669; }
            #stopBtn { background-color: #EF4444; } #stopBtn:hover { background-color: #DC2626; }
            #exportBtn { background-color: #6366F1; } #exportBtn:hover { background-color: #4F46E5; }
            QPushButton:disabled { background-color: #4B5563; color: #9CA3AF; }
            QTableWidget { border: none; font-size: 13px; font-family: "Segoe UI", sans-serif; }
            QTableWidget::item { padding-left: 10px; }
            QHeaderView::section { padding: 12px 10px; border: none; font-size: 12px; font-weight: bold; text-transform: uppercase; }
            QProgressBar { border-radius: 8px; text-align: center; font-weight: bold; }
            QProgressBar::chunk { border-radius: 7px; }
        """ + (
            """ /* Light Theme Specifics */
                .statTitleLabel { color: #6B7280; }
                #statCard { border: 1px solid #E5E7EB; background-color: #FFFFFF; }
                .statValueLabel { color: #111827; }
                QTableWidget { color: #1F2937; border: 1px solid #E5E7EB; gridline-color: #F3F4F6; }
                QTableWidget::item { border-bottom: 1px solid #F3F4F6; }
                QHeaderView::section { background-color: #F9FAFB; color: #6B7280; border-bottom: 1px solid #E5E7EB; }
                QTableCornerButton::section { background-color: #F9FAFB; border-bottom: 1px solid #E5E7EB; }
                QProgressBar { border: 1px solid #E5E7EB; color: #1F2937; background-color: #F3F4F6; }
                QProgressBar::chunk { background-color: #10B981; }
                #themeBtn { background-color: #9CA3AF; } #themeBtn:hover { background-color: #6B7280; }
            """ if theme == 'light' else
            """ /* Dark Theme Specifics */
                .statTitleLabel { color: #9CA3AF; }
                #statCard { background-color: #1F2937; }
                .statValueLabel { color: #FFFFFF; }
                QTableWidget { color: #D1D5DB; background-color: #1F2937; gridline-color: #374151; }
                QTableWidget::item { border-bottom: 1px solid #374151; }
                QHeaderView::section { background-color: #111827; color: #9CA3AF; }
                QTableCornerButton::section { background-color: #111827; }
                QProgressBar { border: 1px solid #374151; color: #D1D5DB; background-color: #1F2937; }
                QProgressBar::chunk { background-color: #10B981; }
                #themeBtn { background-color: #4B5563; } #themeBtn:hover { background-color: #374151; }
            """
        )


    def apply_stylesheet(self):
        """应用当前主题的样式表，并更新所有需要变色的图标"""
        self.setStyleSheet(self.get_stylesheet(self.current_theme))
        
        # 根据当前主题决定图标颜色
        icon_color = '#FFFFFF' if self.current_theme == 'dark' else '#1F2937'

        # 更新所有按钮的图标
        if hasattr(self, 'theme_btn'):
            theme_icon = 'sun' if self.current_theme == 'dark' else 'moon'
            self.set_button_icon(self.theme_btn, theme_icon, '#FFFFFF') # 主题按钮图标颜色保持白色以突出
        if hasattr(self, 'import_btn'):
            self.set_button_icon(self.import_btn, 'import', '#FFFFFF')
        if hasattr(self, 'start_btn'):
            self.set_button_icon(self.start_btn, 'play', '#FFFFFF')
        if hasattr(self, 'stop_btn'):
            self.set_button_icon(self.stop_btn, 'stop', '#FFFFFF')
        if hasattr(self, 'export_btn'):
            self.set_button_icon(self.export_btn, 'export', '#FFFFFF')
        # --- 新增：更新 @ 图标颜色 ---
        if hasattr(self, 'at_icon_label'):
            self.set_button_icon(self.at_icon_label, 'at', icon_color, is_label=True)

    def set_button_icon(self, widget, icon_name, color='currentColor', is_label=False):
        """通用图标设置方法, 兼容 QPushButton 和 QLabel"""
        icon_path = resource_path(f"icons/{icon_name}.svg")
        if os.path.exists(icon_path):
            with open(icon_path, 'r', encoding='utf-8') as f:
                svg_data = f.read().replace('currentColor', color)
            
            renderer = QSvgRenderer(svg_data.encode('utf-8'))
            pixmap = QPixmap(20, 20) # 统一图标尺寸
            pixmap.fill(Qt.transparent)
            painter = QPainter(pixmap)
            renderer.render(painter)
            painter.end()
            
            if is_label:
                widget.setPixmap(pixmap)
            else:
                widget.setIcon(QIcon(pixmap))

    def _create_icon_button(self, text, icon_name, object_name):
        """创建带图标的按钮"""
        btn = QPushButton(text)
        btn.setObjectName(object_name)
        btn.setCursor(Qt.PointingHandCursor)
        self.set_button_icon(btn, icon_name, '#FFFFFF')
        return btn

    def _create_stat_widget(self, value_object_name, title_text, initial_value="0"):
        """创建统计卡片"""
        widget = QWidget()
        widget.setObjectName("statCard")
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(15, 10, 15, 10)
        value_label = QLabel(initial_value)
        value_label.setObjectName(value_object_name)
        value_label.setAlignment(Qt.AlignCenter)
        value_label.setProperty("class", "statValueLabel")
        title_label = QLabel(title_text)
        title_label.setAlignment(Qt.AlignCenter)
        title_label.setProperty("class", "statTitleLabel")
        layout.addWidget(value_label)
        layout.addWidget(title_label)
        return widget

    def init_ui(self):
        """初始化UI界面 (已重新设计手动输入框)"""
        icon_path = resource_path("app_icon.ico")
        if os.path.exists(icon_path): self.setWindowIcon(QIcon(icon_path))
        self.setObjectName("mainWidget")
        self.setWindowTitle("MailPro 批量过滤")
        self.resize(1400, 800)
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(20, 20, 20, 20)
        main_layout.setSpacing(15)

        # 顶部栏
        top_bar_layout = QHBoxLayout()
        title = QLabel("MailPro Email高级分析")
        title.setObjectName("titleLabel")
        top_bar_layout.addWidget(title)
        top_bar_layout.addStretch()

        # 未激活状态的提示控件
        self.activation_status_label = QLabel("🔴 程序未激活")
        self.activation_status_label.setStyleSheet("color: #F87171; font-weight: bold;")
        top_bar_layout.addWidget(self.activation_status_label)
        
        self.show_activation_dialog_btn = QPushButton("🔑 点击激活")
        self.show_activation_dialog_btn.setStyleSheet("background-color: #F59E0B; color: white; font-weight: bold; padding: 10px 16px; border-radius: 6px;")
        self.show_activation_dialog_btn.setCursor(Qt.PointingHandCursor)
        self.show_activation_dialog_btn.clicked.connect(self._show_activation_dialog)
        top_bar_layout.addWidget(self.show_activation_dialog_btn)
        
        # --- 新增：胶囊式输入框容器 ---
        self.manual_add_frame = QFrame()
        self.manual_add_frame.setObjectName("manualAddFrame")
        manual_add_layout = QHBoxLayout(self.manual_add_frame)
        manual_add_layout.setContentsMargins(5, 0, 0, 0) # 左边距留给图标
        manual_add_layout.setSpacing(5)

        self.at_icon_label = QLabel() # 用于显示 @ 图标
        manual_add_layout.addWidget(self.at_icon_label)

        self.manual_add_input = QLineEdit()
        self.manual_add_input.setObjectName("manualAddInput") # 专用ID
        self.manual_add_input.setPlaceholderText("手动输入邮箱...")
        self.manual_add_input.returnPressed.connect(self._handle_manual_add)
        manual_add_layout.addWidget(self.manual_add_input)

        self.manual_add_btn = self._create_icon_button("", "plus", "manualAddBtn")
        self.manual_add_btn.setFixedSize(40, 40) # 调整为正方形
        self.manual_add_btn.clicked.connect(self._handle_manual_add)
        manual_add_layout.addWidget(self.manual_add_btn)
        
        top_bar_layout.addWidget(self.manual_add_frame, 1)
        # --- 补全结束 ---

        separator = QFrame()
        separator.setFrameShape(QFrame.VLine)
        separator.setFrameShadow(QFrame.Sunken)
        top_bar_layout.addWidget(separator)
        
        # 主题切换和批量操作按钮
        self.theme_btn = QPushButton("")
        self.theme_btn.setObjectName("themeBtn")
        self.theme_btn.setFixedSize(42, 42)
        self.theme_btn.setCursor(Qt.PointingHandCursor)
        self.theme_btn.clicked.connect(self.toggle_theme)
        
        self.import_btn = self._create_icon_button(" 批量导入", "import", "importBtn")
        self.start_btn = self._create_icon_button(" 开始", "play", "startBtn")
        self.stop_btn = self._create_icon_button(" 停止", "stop", "stopBtn")
        self.import_btn.clicked.connect(self.import_emails)
        self.start_btn.clicked.connect(self.start_validation)
        self.stop_btn.clicked.connect(self.stop_validation)
        
        top_bar_layout.addWidget(self.theme_btn)
        top_bar_layout.addWidget(self.import_btn)
        top_bar_layout.addWidget(self.start_btn)
        top_bar_layout.addWidget(self.stop_btn)
        main_layout.addLayout(top_bar_layout)
        
        # 统计仪表盘
        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(15)
        self.total_widget = self._create_stat_widget("totalValue", "总计")
        self.processed_widget = self._create_stat_widget("processedValue", "已处理")
        self.valid_widget = self._create_stat_widget("validValue", "有效")
        self.invalid_widget = self._create_stat_widget("invalidValue", "无效")
        self.risky_widget = self._create_stat_widget("riskyValue", "风险")
        self.time_widget = self._create_stat_widget("timeValue", "运行时长", "00:00")
        stats_layout.addWidget(self.total_widget)
        stats_layout.addWidget(self.processed_widget)
        stats_layout.addWidget(self.valid_widget)
        stats_layout.addWidget(self.invalid_widget)
        stats_layout.addWidget(self.risky_widget)
        stats_layout.addWidget(self.time_widget)
        main_layout.addLayout(stats_layout)

        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(True)
        self.progress_bar.hide()
        main_layout.addWidget(self.progress_bar)
        
        # 结果表格
        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels(["原始邮箱", "状态", "分类", "质量分数", "备注"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.setAlternatingRowColors(False)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setShowGrid(False)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(45)
        self.visual_delegate = VisualDelegate(self.table)
        self.table.setItemDelegateForColumn(1, self.visual_delegate)
        self.table.setItemDelegateForColumn(2, self.visual_delegate)
        self.table.setItemDelegateForColumn(3, self.visual_delegate)
        main_layout.addWidget(self.table, 1)

        # 底部导出按钮
        bottom_layout = QHBoxLayout()
        bottom_layout.addStretch()

        # --- 新增：清空列表按钮 ---
        self.clear_btn = self._create_icon_button(" 清空列表", "broom", "stopBtn") # 复用红色按钮样式
        self.clear_btn.clicked.connect(self._show_clear_dialog)
        self.clear_btn.setEnabled(False)
        bottom_layout.addWidget(self.clear_btn)

        self.export_btn = self._create_icon_button(" 导出有效邮箱", "export", "exportBtn")
        self.export_btn.clicked.connect(self.export_results)
        self.export_btn.setEnabled(False)
        bottom_layout.addWidget(self.export_btn)
        main_layout.addLayout(bottom_layout)


    

    def toggle_theme(self):
        """切换日间/夜间主题的槽函数"""
        self.current_theme = 'light' if self.current_theme == 'dark' else 'dark'
        self.apply_stylesheet()

    # --- 后续所有功能性方法 (计时, 导入, 验证, 导出等) 保持不变 ---
    def _update_stats(self):
        self.total_widget.findChild(QLabel, "totalValue").setText(str(self.total_count))
        self.processed_widget.findChild(QLabel, "processedValue").setText(str(self.processed_count))
        self.valid_widget.findChild(QLabel, "validValue").setText(str(self.valid_count))
        self.invalid_widget.findChild(QLabel, "invalidValue").setText(str(self.invalid_count))
        self.risky_widget.findChild(QLabel, "riskyValue").setText(str(self.risky_count))

    def _update_elapsed_time_display(self):
        if self.start_time is None: return
        elapsed_seconds = int(time.monotonic() - self.start_time)
        hours, remainder = divmod(elapsed_seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        time_str = f"{hours:02}:{minutes:02}:{seconds:02}" if hours > 0 else f"{minutes:02}:{seconds:02}"
        self.time_widget.findChild(QLabel, "timeValue").setText(time_str)

    def import_emails(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "导入邮箱文件", "", "所有支持的文件 (*.xlsx *.csv *.txt);;Excel Files (*.xlsx);;CSV Files (*.csv);;Text Files (*.txt)")
        if not file_path: return
        self.progress_dialog = QProgressDialog("正在读取和处理文件...", "取消", 0, 0, self)
        self.progress_dialog.setWindowModality(Qt.WindowModal)
        self.progress_dialog.setWindowTitle("请稍候")
        self.progress_dialog.show()
        worker = FileImportWorker(file_path)
        worker.signals.finished.connect(self.on_import_finished)
        worker.signals.error.connect(self.on_import_error)
        self.thread_pool.start(worker)

    @pyqtSlot(list)
    def on_import_finished(self, emails_list):
        self.progress_dialog.close()
        self.emails_to_process = emails_list
        if not self.emails_to_process:
            QMessageBox.warning(self, "导入为空", "文件中未找到任何有效的邮箱地址。"); return
        self.populate_table()
        self.start_btn.setEnabled(True)
        self.export_btn.setEnabled(True)
        QMessageBox.information(self, "导入成功", f"成功导入并去重 {len(self.emails_to_process)} 个邮箱。")

    @pyqtSlot(str)
    def on_import_error(self, error_message):
        self.progress_dialog.close()
        QMessageBox.critical(self, "导入失败", error_message)

    def populate_table(self):
        self.total_count = len(self.emails_to_process)
        self.processed_count = 0
        self.valid_count = 0
        self.invalid_count = 0
        self.risky_count = 0
        self._update_stats()
        self.table.setRowCount(self.total_count)
        for row, email in enumerate(self.emails_to_process):
            self.table.setItem(row, 0, QTableWidgetItem(email))
            self.table.setItem(row, 4, QTableWidgetItem(""))
            for col in range(1, 4):
                item = QTableWidgetItem("---")
                item.setTextAlignment(Qt.AlignCenter)
                self.table.setItem(row, col, item)
        # 激活清空和导出按钮
        self._update_ui_for_activation_status()


    def start_validation(self):
        if not self.emails_to_process:
            QMessageBox.warning(self, "提示", "请先导入邮箱列表。"); return
        self.is_running = True
        self.start_btn.setEnabled(False)
        self.import_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress_bar.setMaximum(self.total_count)
        self.progress_bar.setValue(0)
        self.progress_bar.setFormat(f"正在准备任务... (0%)")
        self.progress_bar.show()
        self.start_time = time.monotonic()
        self.time_widget.findChild(QLabel, "timeValue").setText("00:00")
        self.timer.start()
        task_submitter = TaskSubmitter(self)
        QThreadPool.globalInstance().start(task_submitter)
        self.progress_bar.setFormat(f"正在验证: %v / %m (%p%)")

    def stop_validation(self):
        if not self.is_running: return
        self.is_running = False
        self.timer.stop()
        self._update_elapsed_time_display()
        self.thread_pool.clear()
        self.on_validation_finished("验证已由用户手动停止。")

    @pyqtSlot(int, dict)
    def update_result(self, row, result):
        if not self.is_running: return
        self.processed_count += 1
        if result["status"] == "有效": self.valid_count += 1
        elif result["status"] == "无效": self.invalid_count += 1
        elif result["status"] == "风险": self.risky_count += 1
        self.table.item(row, 1).setText(result["status"])
        self.table.item(row, 2).setText(result["category"])
        self.table.item(row, 3).setText(str(result["score"]))
        self.table.item(row, 4).setText(result["notes"])
        self.progress_bar.setValue(self.processed_count)
        self._update_stats()
        if self.processed_count == self.total_count and self.is_running:
            self.on_validation_finished("所有邮件验证完成！")

    def on_validation_finished(self, message):
        self.is_running = False
        self.timer.stop()
        self._update_elapsed_time_display()
        self.start_btn.setEnabled(True)
        self.import_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.progress_bar.setFormat(message)
        if "完成" in message:
            QMessageBox.information(self, "完成", message)

    def export_results(self):
        if self.table.rowCount() == 0:
            QMessageBox.warning(self, "无数据", "没有可导出的数据。"); return
        path, _ = QFileDialog.getSaveFileName(self, "保存数据", "verified_emails.xlsx", "Excel Files (*.xlsx)")
        if not path: return
        try:
            data = []
            for row in range(self.table.rowCount()):
                if self.table.item(row, 1) and self.table.item(row, 1).text() == "有效":
                    data.append({
                        "Email": self.table.item(row, 0).text(),
                        "Category": self.table.item(row, 2).text(),
                        "Score": int(self.table.item(row, 3).text()),
                        "Notes": self.table.item(row, 4).text(),
                    })
            if not data:
                QMessageBox.information(self, "无有效邮箱", "列表中没有状态为'有效'的邮箱可供导出。"); return
            df = pd.DataFrame(data)
            df.to_excel(path, index=False)
            QMessageBox.information(self, "导出成功", f"成功导出 {len(data)} 条有效邮箱数据到 Excel 文件。")
        except Exception as e:
            QMessageBox.critical(self, "导出失败", f"导出过程中发生错误: {e}")

    def closeEvent(self, event):
        self.stop_validation()
        self.thread_pool.waitForDone(2000)
        event.accept()


    def _handle_manual_add(self):
        email = self.manual_add_input.text().strip()
        if not email:
            return

        # 简单的客户端格式检查
        if '@' not in email or '.' not in email.split('@')[1]:
            QMessageBox.warning(self, "格式错误", "请输入一个有效的邮箱地址。")
            return
            
        # 检查是否已存在
        if email in self.emails_to_process:
            QMessageBox.information(self, "重复添加", f"邮箱 '{email}' 已存在于列表中。")
            self.manual_add_input.clear()
            return
            
        # 更新数据和UI
        self.emails_to_process.insert(0, email) # 插入到列表开头
        self.total_count += 1
        self._update_stats()
        
        self.table.insertRow(0) # 在表格最上方插入新行
        self.table.setItem(0, 0, QTableWidgetItem(email))
        for col in range(1, 5):
            item = QTableWidgetItem("待验证...")
            item.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(0, col, item)
        
        # 为这一个新邮箱启动后台验证线程
        worker = EmailValidationWorker(0, email)
        # 连接到专门为手动添加准备的更新槽函数
        worker.signals.result_ready.connect(self.update_result_for_manual_add)
        self.thread_pool.start(worker)

        self.manual_add_input.clear() # 清空输入框

        # 调用UI更新函数，以根据新的 total_count 启用“清空”和“导出”按钮
        self._update_ui_for_activation_status()

    @pyqtSlot(int, dict)
    def update_result_for_manual_add(self, row, result):
        """专门为手动添加准备的更新函数，因为它总是在第0行"""
        # 注意：这里的row参数(总是0)在这里是准确的，因为我们只处理第0行
        self.processed_count += 1
        if result["status"] == "有效": self.valid_count += 1
        elif result["status"] == "无效": self.invalid_count += 1
        elif result["status"] == "风险": self.risky_count += 1
        
        self.table.item(0, 1).setText(result["status"])
        self.table.item(0, 2).setText(result["category"])
        self.table.item(0, 3).setText(str(result["score"]))
        self.table.item(0, 4).setText(result["notes"])
        self._update_stats()


        # --- 新增：处理清空操作的核心方法 ---
    def _show_clear_dialog(self):
        """显示清空选项对话框，并根据用户的选择执行操作"""
        if self.total_count == 0:
            QMessageBox.information(self, "提示", "当前列表为空，无需清理。")
            return

        dialog = ClearDialog(theme=self.current_theme, parent=self)
        result = dialog.exec_() # .exec_()会返回我们设置的自定义代码

        if result == ClearDialog.ClearInvalid:
            self._clear_non_valid_emails()
        elif result == ClearDialog.ClearAll:
            self._clear_all_emails()

    def _clear_all_emails(self):
        """清空所有邮箱和统计数据"""
        self.table.setRowCount(0)
        self.emails_to_process.clear()
        
        # 重置所有计数器
        self.total_count = 0
        self.processed_count = 0
        self.valid_count = 0
        self.invalid_count = 0
        self.risky_count = 0
        
        self._update_stats()
        self._update_ui_for_activation_status() # 禁用相关按钮
        QMessageBox.information(self, "操作完成", "所有邮箱已清空。")

    def _clear_non_valid_emails(self):
        """仅清空状态为“无效”或“风险”的邮箱"""
        emails_to_keep = []
        rows_to_remove = []

        # 从后往前遍历，避免删除时行号错乱
        for row in range(self.table.rowCount() - 1, -1, -1):
            status_item = self.table.item(row, 1)
            # 检查item是否存在且文本不是“有效”
            if status_item and status_item.text() != "有效":
                rows_to_remove.append(row)
            else:
                email_item = self.table.item(row, 0)
                if email_item:
                    emails_to_keep.append(email_item.text())
        
        if not rows_to_remove:
            QMessageBox.information(self, "无需清理", "列表中没有“无效”或“风险”状态的邮箱。")
            return

        # 批量删除行
        for row in rows_to_remove:
            self.table.removeRow(row)

        # 更新数据源和统计
        self.emails_to_process = list(reversed(emails_to_keep))
        self.total_count = len(self.emails_to_process)
        # 重新计算已处理和分类的统计
        self.processed_count = 0
        self.valid_count = 0
        self.invalid_count = 0
        self.risky_count = 0
        for row in range(self.table.rowCount()):
            status_item = self.table.item(row, 1)
            if status_item and status_item.text() != "待验证...":
                self.processed_count += 1
                if status_item.text() == "有效": self.valid_count += 1
                elif status_item.text() == "无效": self.invalid_count += 1
                elif status_item.text() == "风险": self.risky_count += 1

        self._update_stats()
        self._update_ui_for_activation_status()
        QMessageBox.information(self, "操作完成", f"已清空 {len(rows_to_remove)} 个无效或风险邮箱。")



# --- 新增：激活对话框 (V2.0 - 全新现代化设计) ---
class ActivationDialog(QDialog):
    def __init__(self, theme='dark', parent=None):
        super().__init__(parent)
        self.current_theme = theme
        self.purchase_url = "https://www.example.com/purchase"
        self.init_ui()
        self.apply_stylesheet()

    def get_stylesheet(self):
        """根据主题返回对应的QSS样式"""
        if self.current_theme == 'light':
            # 亮色主题
            return """
                #activationDialog { background-color: #F9FAFB; }
                QLabel { color: #1F2937; font-family: "Segoe UI", sans-serif; }
                #titleLabel { font-size: 18px; font-weight: bold; }
                #infoLabel { color: #6B7280; }
                QLineEdit { 
                    background-color: #FFFFFF; border: 1px solid #D1D5DB; border-radius: 6px; 
                    padding: 10px; font-size: 14px; color: #111827; 
                }
                QLineEdit:focus { border: 1px solid #3B82F6; }
                QPushButton { 
                    background-color: #3B82F6; color: white; border: none; border-radius: 6px; 
                    padding: 10px; font-size: 14px; font-weight: bold;
                }
                QPushButton:hover { background-color: #2563EB; }
                QPushButton:disabled { background-color: #D1D5DB; }
                #errorLabel { color: #EF4444; }
                #machineIdLabel { color: #9CA3AF; }
            """
        else:
            # 暗色主题
            return """
                #activationDialog { background-color: #111827; }
                QLabel { color: #D1D5DB; font-family: "Segoe UI", sans-serif; }
                #titleLabel { font-size: 18px; font-weight: bold; }
                #infoLabel { color: #6B7280; }
                QLineEdit { 
                    background-color: #1F2937; border: 1px solid #4B5563; border-radius: 6px; 
                    padding: 10px; font-size: 14px; color: #F9FAFB; 
                }
                QLineEdit:focus { border: 1px solid #3B82F6; }
                QPushButton { 
                    background-color: #3B82F6; color: white; border: none; border-radius: 6px; 
                    padding: 10px; font-size: 14px; font-weight: bold;
                }
                QPushButton:hover { background-color: #2563EB; }
                QPushButton:disabled { background-color: #4B5563; }
                #errorLabel { color: #F87171; }
                #machineIdLabel { color: #4B5563; }
            """

    def apply_stylesheet(self):
        self.setStyleSheet(self.get_stylesheet())
        # 更新图标颜色以适应主题
        icon_color = '#6B7280' if self.current_theme == 'light' else '#4B5563'
        self.set_icon(self.icon_label, "lock", 48, icon_color)

    def set_icon(self, label, icon_name, size, color):
        """为 QLabel 设置 SVG 图标"""
        icon_path = resource_path(f"icons/{icon_name}.svg")
        if os.path.exists(icon_path):
            with open(icon_path, 'r', encoding='utf-8') as f:
                svg_data = f.read().replace('currentColor', color)
            
            renderer = QSvgRenderer(svg_data.encode('utf-8'))
            pixmap = QPixmap(size, size)
            pixmap.fill(Qt.transparent)
            painter = QPainter(pixmap)
            renderer.render(painter)
            painter.end()
            label.setPixmap(pixmap)

    def init_ui(self):
        self.setObjectName("activationDialog")
        self.setWindowTitle("程序激活 - MailPro 高级分析")
        self.setFixedSize(420, 350) # 稍微增加一点高度以容纳新按钮
        
        icon_path = resource_path("app_icon.ico")
        if os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(15)
        layout.setAlignment(Qt.AlignTop)

        # 顶部图标、标题和描述 (不变)
        self.icon_label = QLabel()
        self.icon_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.icon_label)
        title_label = QLabel("激活 MailPro 高级分析")
        title_label.setObjectName("titleLabel")
        title_label.setAlignment(Qt.AlignCenter)
        info_label = QLabel("请输入您的激活码以解锁全部功能")
        info_label.setObjectName("infoLabel")
        info_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(title_label)
        layout.addWidget(info_label)
        layout.addSpacing(10)

        # 输入框 (不变)
        self.key_input = QLineEdit()
        self.key_input.setPlaceholderText("XXXX-XXXX-XXXX-XXXX")
        layout.addWidget(self.key_input)
        
        # --- 修改：激活按钮和购买按钮的布局 ---
        action_layout = QHBoxLayout()
        self.purchase_btn = QPushButton("购买激活码")
        self.purchase_btn.setCursor(Qt.PointingHandCursor)
        self.purchase_btn.setStyleSheet("background-color: transparent; color: #3B82F6; font-weight: normal; text-decoration: underline;")
        self.purchase_btn.clicked.connect(self.open_purchase_url)

        self.activate_btn = QPushButton("立即激活")
        self.activate_btn.setCursor(Qt.PointingHandCursor)
        self.activate_btn.clicked.connect(self.handle_activation)
        
        action_layout.addWidget(self.purchase_btn)
        action_layout.addStretch()
        action_layout.addWidget(self.activate_btn)
        
        layout.addLayout(action_layout) # 将按钮布局添加到主布局
        # --- 修改结束 ---
        
        layout.addStretch(1)

        # 错误和机器码标签 (不变)
        self.error_label = QLabel("")
        self.error_label.setObjectName("errorLabel")
        self.error_label.setAlignment(Qt.AlignCenter)
        self.machine_id_label = QLabel(f"您的机器码: {get_machine_id()}")
        self.machine_id_label.setObjectName("machineIdLabel")
        self.machine_id_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.machine_id_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.error_label)
        layout.addWidget(self.machine_id_label)


    # --- 新增：打开购买链接的方法 ---
    def open_purchase_url(self):
        """在用户的默认浏览器中打开购买链接"""
        webbrowser.open(self.purchase_url)

    def handle_activation(self):
        license_key = self.key_input.text().strip()
        if not license_key:
            self.error_label.setText("激活码不能为空。")
            return

        self.activate_btn.setText("正在激活...")
        self.activate_btn.setEnabled(False)
        self.error_label.setText("")

        try:
            payload = { "licenseKey": license_key, "machineId": get_machine_id() }
            response = requests.post(ACTIVATION_API_URL, json=payload, timeout=15)
            response_data = response.json()

            if response.status_code == 200 and response_data.get("success"):
                save_activation(license_key)
                QMessageBox.information(self, "成功", "程序激活成功！感谢您的支持。")
                self.accept()
            else:
                message = response_data.get("message", "未知错误，请重试。")
                self.error_label.setText(f"激活失败: {message}")
        except requests.RequestException:
            self.error_label.setText("网络错误: 无法连接到激活服务器。")
        finally:
            self.activate_btn.setText("立即激活")
            self.activate_btn.setEnabled(True)




# --- 新增：清空选项对话框 ---
class ClearDialog(QDialog):
    # 定义自定义返回码
    ClearInvalid = 101
    ClearAll = 102

    def __init__(self, theme='dark', parent=None):
        super().__init__(parent)
        self.current_theme = theme
        self.init_ui()
        self.apply_stylesheet()

    def get_stylesheet(self):
        """根据主题返回对应的QSS样式"""
        if self.current_theme == 'light':
            return """
                #clearDialog { background-color: #F9FAFB; }
                QLabel { color: #1F2937; font-family: "Segoe UI", sans-serif; }
                #titleLabel { font-size: 18px; font-weight: bold; }
                #infoLabel { color: #6B7280; }
                QPushButton { border: none; border-radius: 8px; padding: 12px; font-size: 14px; font-weight: bold; }
                #clearInvalidBtn { background-color: #F59E0B; color: white; }
                #clearInvalidBtn:hover { background-color: #D97706; }
                #clearAllBtn { background-color: #EF4444; color: white; }
                #clearAllBtn:hover { background-color: #DC2626; }
            """
        else: # dark theme
            return """
                #clearDialog { background-color: #111827; }
                QLabel { color: #D1D5DB; font-family: "Segoe UI", sans-serif; }
                #titleLabel { font-size: 18px; font-weight: bold; }
                #infoLabel { color: #6B7280; }
                QPushButton { border: none; border-radius: 8px; padding: 12px; font-size: 14px; font-weight: bold;}
                #clearInvalidBtn { background-color: #F59E0B; color: white; }
                #clearInvalidBtn:hover { background-color: #D97706; }
                #clearAllBtn { background-color: #EF4444; color: white; }
                #clearAllBtn:hover { background-color: #DC2626; }
            """

    def apply_stylesheet(self):
        self.setStyleSheet(self.get_stylesheet())
        icon_color = '#6B7280' if self.current_theme == 'light' else '#4B5563'
        self.set_icon(self.icon_label, "broom", 48, icon_color)

    def set_icon(self, label, icon_name, size, color):
        icon_path = resource_path(f"icons/{icon_name}.svg")
        if os.path.exists(icon_path):
            with open(icon_path, 'r', encoding='utf-8') as f:
                svg_data = f.read().replace('currentColor', color)
            renderer = QSvgRenderer(svg_data.encode('utf-8'))
            pixmap = QPixmap(size, size); pixmap.fill(Qt.transparent)
            painter = QPainter(pixmap); renderer.render(painter); painter.end()
            label.setPixmap(pixmap)

    def init_ui(self):
        self.setObjectName("clearDialog")
        self.setWindowTitle("清空选项")
        self.setFixedSize(400, 280)
        
        icon_path = resource_path("app_icon.ico")
        if os.path.exists(icon_path): self.setWindowIcon(QIcon(icon_path))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(15)
        layout.setAlignment(Qt.AlignTop)

        self.icon_label = QLabel()
        self.icon_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.icon_label)

        title_label = QLabel("清空验证列表")
        title_label.setObjectName("titleLabel")
        title_label.setAlignment(Qt.AlignCenter)

        info_label = QLabel("请选择您要执行的清理操作：")
        info_label.setObjectName("infoLabel")
        info_label.setAlignment(Qt.AlignCenter)
        
        layout.addWidget(title_label)
        layout.addWidget(info_label)
        layout.addStretch(1)

        clear_invalid_btn = QPushButton("仅清空“无效”和“风险”项")
        clear_invalid_btn.setObjectName("clearInvalidBtn")
        clear_invalid_btn.clicked.connect(lambda: self.done(self.ClearInvalid))
        layout.addWidget(clear_invalid_btn)

        clear_all_btn = QPushButton("清空全部邮箱")
        clear_all_btn.setObjectName("clearAllBtn")
        clear_all_btn.clicked.connect(lambda: self.done(self.ClearAll))
        layout.addWidget(clear_all_btn)



# if __name__ == "__main__":
#     app = QApplication(sys.argv)
#     palette = QPalette()
#     palette.setColor(QPalette.Window, QColor("#111827"))
#     palette.setColor(QPalette.WindowText, QColor("#D1D5DB"))
#     app.setPalette(palette)

#     is_activated, license_key = check_activation()

#     if is_activated:
#         window = EmailValidatorAppModern()
#         window.show()
#         sys.exit(app.exec_())
#     else:
#         # --- 修改：在创建激活窗口时传递主题信息 ---
#         # 我们可以假定未激活时总是先显示暗色主题
#         activation_dialog = ActivationDialog(theme='dark')
#         # --- 修改结束 ---
        
#         if activation_dialog.exec_() == QDialog.Accepted:
#             window = EmailValidatorAppModern()
#             window.show()
#             sys.exit(app.exec_())
#         else:
#             sys.exit(0)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    
    palette = QPalette()
    palette.setColor(QPalette.Window, QColor("#111827"))
    palette.setColor(QPalette.WindowText, QColor("#D1D5DB"))
    app.setPalette(palette)

    # 启动逻辑简化：无论如何都直接创建并显示主窗口
    window = EmailValidatorAppModern()
    window.show()
    sys.exit(app.exec_())





