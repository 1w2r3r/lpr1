"""
工具函数模块
Utility Functions Module

提供通用的工具函数，包括：
- 数据转换工具
- 加密解密工具
- 文件处理工具
- 日期时间工具
- 字符串处理工具
"""

import hashlib
import base64
import json
import csv
import os
import re
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Union
import uuid
import logging
from pathlib import Path
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

logger = logging.getLogger(__name__)


class DataUtils:
    """数据工具类"""
    
    @staticmethod
    def generate_id(prefix: str = "") -> str:
        """生成唯一ID"""
        unique_id = str(uuid.uuid4()).replace('-', '')
        return f"{prefix}{unique_id}" if prefix else unique_id
    
    @staticmethod
    def mask_sensitive_data(value: str, mask_char: str = "*", 
                          keep_start: int = 2, keep_end: int = 2) -> str:
        """脱敏处理敏感数据"""
        if not value or len(value) <= keep_start + keep_end:
            return mask_char * len(value) if value else ""
        
        start_part = value[:keep_start]
        end_part = value[-keep_end:] if keep_end > 0 else ""
        middle_part = mask_char * (len(value) - keep_start - keep_end)
        
        return start_part + middle_part + end_part
    
    @staticmethod
    def validate_phone_number(phone: str) -> bool:
        """验证手机号码格式"""
        pattern = r"^1[3-9]\d{9}$"
        return bool(re.match(pattern, phone))
    
    @staticmethod
    def validate_email(email: str) -> bool:
        """验证邮箱格式"""
        pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
        return bool(re.match(pattern, email))
    
    @staticmethod
    def validate_id_card(id_card: str) -> bool:
        """验证身份证号码格式"""
        pattern = r"^\d{17}[\dXx]$"
        return bool(re.match(pattern, id_card))
    
    @staticmethod
    def clean_text(text: str) -> str:
        """清理文本内容"""
        if not text:
            return ""
        
        # 移除多余的空白字符
        text = re.sub(r'\s+', ' ', text.strip())
        
        # 移除特殊字符
        text = re.sub(r'[^\w\s\u4e00-\u9fff]', '', text)
        
        return text
    
    @staticmethod
    def extract_keywords(text: str, max_keywords: int = 10) -> List[str]:
        """提取关键词"""
        try:
            import jieba
            import jieba.analyse
            
            # 使用TF-IDF提取关键词
            keywords = jieba.analyse.extract_tags(text, topK=max_keywords)
            return keywords
        except ImportError:
            # 如果jieba不可用，使用简单的词频统计
            words = text.split()
            word_freq = {}
            for word in words:
                if len(word) > 1:  # 过滤单字符
                    word_freq[word] = word_freq.get(word, 0) + 1
            
            # 按频率排序
            sorted_words = sorted(word_freq.items(), key=lambda x: x[1], reverse=True)
            return [word for word, freq in sorted_words[:max_keywords]]


class EncryptionUtils:
    """加密工具类"""
    
    def __init__(self, password: str = None):
        self.password = password or "default-encryption-key-2023"
        self.key = self._derive_key(self.password)
        self.cipher = Fernet(self.key)
    
    def _derive_key(self, password: str) -> bytes:
        """从密码派生加密密钥"""
        password_bytes = password.encode()
        salt = b'salt_for_data_classification'  # 在实际应用中应使用随机盐
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password_bytes))
        return key
    
    def encrypt(self, data: str) -> str:
        """加密数据"""
        try:
            encrypted_data = self.cipher.encrypt(data.encode())
            return base64.urlsafe_b64encode(encrypted_data).decode()
        except Exception as e:
            logger.error(f"数据加密失败: {e}")
            return ""
    
    def decrypt(self, encrypted_data: str) -> str:
        """解密数据"""
        try:
            encrypted_bytes = base64.urlsafe_b64decode(encrypted_data.encode())
            decrypted_data = self.cipher.decrypt(encrypted_bytes)
            return decrypted_data.decode()
        except Exception as e:
            logger.error(f"数据解密失败: {e}")
            return ""
    
    @staticmethod
    def hash_data(data: str, algorithm: str = "sha256") -> str:
        """对数据进行哈希处理"""
        try:
            if algorithm == "md5":
                hash_obj = hashlib.md5()
            elif algorithm == "sha1":
                hash_obj = hashlib.sha1()
            elif algorithm == "sha256":
                hash_obj = hashlib.sha256()
            else:
                raise ValueError(f"不支持的哈希算法: {algorithm}")
            
            hash_obj.update(data.encode())
            return hash_obj.hexdigest()
        except Exception as e:
            logger.error(f"数据哈希失败: {e}")
            return ""


class FileUtils:
    """文件工具类"""
    
    @staticmethod
    def ensure_directory(directory_path: str) -> bool:
        """确保目录存在"""
        try:
            Path(directory_path).mkdir(parents=True, exist_ok=True)
            return True
        except Exception as e:
            logger.error(f"创建目录失败: {e}")
            return False
    
    @staticmethod
    def read_json_file(file_path: str) -> Dict[str, Any]:
        """读取JSON文件"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"读取JSON文件失败: {e}")
            return {}
    
    @staticmethod
    def write_json_file(data: Dict[str, Any], file_path: str) -> bool:
        """写入JSON文件"""
        try:
            FileUtils.ensure_directory(os.path.dirname(file_path))
            with open(file_path, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            return True
        except Exception as e:
            logger.error(f"写入JSON文件失败: {e}")
            return False
    
    @staticmethod
    def read_csv_file(file_path: str) -> List[Dict[str, Any]]:
        """读取CSV文件"""
        try:
            data = []
            with open(file_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    data.append(dict(row))
            return data
        except Exception as e:
            logger.error(f"读取CSV文件失败: {e}")
            return []
    
    @staticmethod
    def write_csv_file(data: List[Dict[str, Any]], file_path: str) -> bool:
        """写入CSV文件"""
        try:
            if not data:
                return False
            
            FileUtils.ensure_directory(os.path.dirname(file_path))
            with open(file_path, 'w', encoding='utf-8-sig', newline='') as f:
                fieldnames = data[0].keys()
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(data)
            return True
        except Exception as e:
            logger.error(f"写入CSV文件失败: {e}")
            return False
    
    @staticmethod
    def get_file_size(file_path: str) -> int:
        """获取文件大小（字节）"""
        try:
            return os.path.getsize(file_path)
        except Exception as e:
            logger.error(f"获取文件大小失败: {e}")
            return 0
    
    @staticmethod
    def get_file_extension(file_path: str) -> str:
        """获取文件扩展名"""
        return Path(file_path).suffix.lower()
    
    @staticmethod
    def is_file_exists(file_path: str) -> bool:
        """检查文件是否存在"""
        return Path(file_path).exists()


class DateTimeUtils:
    """日期时间工具类"""
    
    @staticmethod
    def now() -> datetime:
        """获取当前时间"""
        return datetime.now()
    
    @staticmethod
    def format_datetime(dt: datetime, format_str: str = "%Y-%m-%d %H:%M:%S") -> str:
        """格式化日期时间"""
        return dt.strftime(format_str)
    
    @staticmethod
    def parse_datetime(date_str: str, format_str: str = "%Y-%m-%d %H:%M:%S") -> Optional[datetime]:
        """解析日期时间字符串"""
        try:
            return datetime.strptime(date_str, format_str)
        except Exception as e:
            logger.error(f"解析日期时间失败: {e}")
            return None
    
    @staticmethod
    def add_days(dt: datetime, days: int) -> datetime:
        """添加天数"""
        return dt + timedelta(days=days)
    
    @staticmethod
    def add_hours(dt: datetime, hours: int) -> datetime:
        """添加小时数"""
        return dt + timedelta(hours=hours)
    
    @staticmethod
    def get_timestamp() -> int:
        """获取时间戳"""
        return int(datetime.now().timestamp())
    
    @staticmethod
    def from_timestamp(timestamp: int) -> datetime:
        """从时间戳创建日期时间"""
        return datetime.fromtimestamp(timestamp)


class ValidationUtils:
    """验证工具类"""
    
    @staticmethod
    def is_valid_json(json_str: str) -> bool:
        """验证JSON字符串格式"""
        try:
            json.loads(json_str)
            return True
        except json.JSONDecodeError:
            return False
    
    @staticmethod
    def is_numeric(value: str) -> bool:
        """验证是否为数字"""
        try:
            float(value)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def is_integer(value: str) -> bool:
        """验证是否为整数"""
        try:
            int(value)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def is_in_range(value: Union[int, float], min_val: Union[int, float], 
                   max_val: Union[int, float]) -> bool:
        """验证数值是否在指定范围内"""
        return min_val <= value <= max_val
    
    @staticmethod
    def is_valid_url(url: str) -> bool:
        """验证URL格式"""
        pattern = r"^https?://(?:[-\w.])+(?:\:[0-9]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.])*)?(?:\#(?:[\w.])*)?)?$"
        return bool(re.match(pattern, url))


class LogUtils:
    """日志工具类"""
    
    @staticmethod
    def setup_logger(name: str, log_file: str = None, level: int = logging.INFO) -> logging.Logger:
        """设置日志记录器"""
        logger = logging.getLogger(name)
        logger.setLevel(level)
        
        # 创建格式化器
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        
        # 控制台处理器
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        
        # 文件处理器
        if log_file:
            FileUtils.ensure_directory(os.path.dirname(log_file))
            file_handler = logging.FileHandler(log_file, encoding='utf-8')
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        
        return logger
    
    @staticmethod
    def log_operation(operation: str, details: Dict[str, Any], 
                     logger_instance: logging.Logger = None):
        """记录操作日志"""
        if logger_instance is None:
            logger_instance = logger
        
        log_message = f"操作: {operation}"
        if details:
            log_message += f" - 详情: {json.dumps(details, ensure_ascii=False)}"
        
        logger_instance.info(log_message)


class ConfigUtils:
    """配置工具类"""
    
    @staticmethod
    def load_config(config_file: str) -> Dict[str, Any]:
        """加载配置文件"""
        try:
            if config_file.endswith('.json'):
                return FileUtils.read_json_file(config_file)
            elif config_file.endswith('.yaml') or config_file.endswith('.yml'):
                import yaml
                with open(config_file, 'r', encoding='utf-8') as f:
                    return yaml.safe_load(f)
            else:
                logger.warning(f"不支持的配置文件格式: {config_file}")
                return {}
        except Exception as e:
            logger.error(f"加载配置文件失败: {e}")
            return {}
    
    @staticmethod
    def save_config(config: Dict[str, Any], config_file: str) -> bool:
        """保存配置文件"""
        try:
            if config_file.endswith('.json'):
                return FileUtils.write_json_file(config, config_file)
            elif config_file.endswith('.yaml') or config_file.endswith('.yml'):
                import yaml
                FileUtils.ensure_directory(os.path.dirname(config_file))
                with open(config_file, 'w', encoding='utf-8') as f:
                    yaml.dump(config, f, allow_unicode=True, default_flow_style=False)
                return True
            else:
                logger.warning(f"不支持的配置文件格式: {config_file}")
                return False
        except Exception as e:
            logger.error(f"保存配置文件失败: {e}")
            return False


class PerformanceUtils:
    """性能工具类"""
    
    @staticmethod
    def measure_time(func):
        """装饰器：测量函数执行时间"""
        def wrapper(*args, **kwargs):
            start_time = datetime.now()
            result = func(*args, **kwargs)
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            logger.info(f"函数 {func.__name__} 执行时间: {duration:.3f}秒")
            return result
        return wrapper
    
    @staticmethod
    def get_memory_usage() -> Dict[str, float]:
        """获取内存使用情况"""
        try:
            import psutil
            process = psutil.Process()
            memory_info = process.memory_info()
            return {
                "rss": memory_info.rss / 1024 / 1024,  # MB
                "vms": memory_info.vms / 1024 / 1024,  # MB
                "percent": process.memory_percent()
            }
        except ImportError:
            return {"error": "psutil库未安装"}


if __name__ == "__main__":
    # 测试代码
    print("数据工具测试:")
    
    # 测试ID生成
    print(f"生成ID: {DataUtils.generate_id('DATA_')}")
    
    # 测试数据脱敏
    phone = "13812345678"
    masked_phone = DataUtils.mask_sensitive_data(phone)
    print(f"原手机号: {phone}")
    print(f"脱敏后: {masked_phone}")
    
    # 测试加密工具
    print("\n加密工具测试:")
    encryption = EncryptionUtils("test-password")
    original_text = "这是敏感数据"
    encrypted = encryption.encrypt(original_text)
    decrypted = encryption.decrypt(encrypted)
    print(f"原文: {original_text}")
    print(f"加密后: {encrypted[:20]}...")
    print(f"解密后: {decrypted}")
    
    # 测试哈希
    hash_value = EncryptionUtils.hash_data("test data")
    print(f"哈希值: {hash_value}")
    
    # 测试日期时间工具
    print("\n日期时间工具测试:")
    now = DateTimeUtils.now()
    formatted = DateTimeUtils.format_datetime(now)
    timestamp = DateTimeUtils.get_timestamp()
    print(f"当前时间: {formatted}")
    print(f"时间戳: {timestamp}")