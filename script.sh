#!/usr/bin/env bash

# =============================================
# Цвета для вывода
# =============================================
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
GRAY='\033[0;90m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

# =============================================
# ЭТАП 1: Определение семейства ОС
# =============================================
detect_os_family() {
    OS_FAMILY="UNKNOWN"

    if [ -f /etc/os-release ]; then
        . /etc/os-release 2>/dev/null || true

        case "${ID_LIKE:-$ID}" in
            *debian*|*ubuntu*|*astra*)
                OS_FAMILY="DEBIAN"
                ;;
            *rhel*|*fedora*|*centos*|*rocky*|*alma*)
                OS_FAMILY="RHEL"
                ;;
            *arch*)
                OS_FAMILY="ARCH"
                ;;
        esac
    fi

    if [ "$OS_FAMILY" = "UNKNOWN" ]; then
        if [ -f /etc/redhat-release ] || [ -f /etc/centos-release ] || [ -f /etc/fedora-release ]; then
            OS_FAMILY="RHEL"
        elif [ -f /etc/arch-release ]; then
            OS_FAMILY="ARCH"
        elif [ -f /etc/debian_version ]; then
            OS_FAMILY="DEBIAN"
        fi
    fi

    if [ -f /etc/os-release ] && grep -qi "astra" /etc/os-release; then
        OS_FAMILY="DEBIAN"
    fi

    echo -e "${GRAY}Обнаружено семейство ОС: ${BOLD}$OS_FAMILY${NC}"
}

# =============================================
# Общие функции
# =============================================
print_header() {
    local header="$1"
    echo -e "\n${BLUE}${BOLD}$header${NC}"
    echo -e "\n$header" >> "$REPORT_FILE"
    echo "================================" >> "$REPORT_FILE"
}

print_info() {
    local label="$1"
    local value="$2"
    echo -e "${BOLD}$label:${NC} $value"
    echo "$label: $value" >> "$REPORT_FILE"
}

check_security() {
    local test_name="$1"
    local status="$2"
    local message="$3"

    case $status in
        "PASS")
            echo -e "${GREEN}[PASS]${NC} $test_name ${GRAY}- $message${NC}"
            echo "[PASS] $test_name - $message" >> "$REPORT_FILE"
            ;;
        "WARN")
            echo -e "${YELLOW}[WARN]${NC} $test_name ${GRAY}- $message${NC}"
            echo "[WARN] $test_name - $message" >> "$REPORT_FILE"
            ;;
        "FAIL")
            echo -e "${RED}[FAIL]${NC} $test_name ${GRAY}- $message${NC}"
            echo "[FAIL] $test_name - $message" >> "$REPORT_FILE"
            ;;
    esac
    echo "" >> "$REPORT_FILE"
}

iptables_summary() {
    local input_rules=$(sudo iptables -L INPUT -n 2>/dev/null | grep -c '^ACCEPT\|^DROP\|^REJECT')
    local output_rules=$(sudo iptables -L OUTPUT -n 2>/dev/null | grep -c '^ACCEPT\|^DROP\|^REJECT')
    local forward_rules=$(sudo iptables -L FORWARD -n 2>/dev/null | grep -c '^ACCEPT\|^DROP\|^REJECT')

    echo "┌─ IPTables ───────────────┐"
    echo "│ INPUT    : $(printf "%3d" $input_rules) правил    │"
    echo "│ OUTPUT   : $(printf "%3d" $output_rules) правил    │"
    echo "│ FORWARD  : $(printf "%3d" $forward_rules) правил    │"
    echo "└──────────────────────────┘"
}

# =============================================
# Начало аудита
# =============================================
TIMESTAMP=$(date +"%d_%m_%Y_%H:%M")
REPORT_FILE="отчет_по_аудиту_${TIMESTAMP}.txt"

echo -e "${GREEN}${BOLD}Скрипт проведения аудита${NC}"
echo -e "${GRAY}Начало аудита в $(date)${NC}\n"

echo "Скрипт проведения аудита" > "$REPORT_FILE"
echo "Начало аудита: $(date)" >> "$REPORT_FILE"
echo "================================" >> "$REPORT_FILE"

detect_os_family

print_header "Системная информация"

case $OS_FAMILY in
    DEBIAN)
        echo -e "${GREEN}Сбор системной информации для Debian/Astra...${NC}"

        OS_INFO=$(grep PRETTY_NAME /etc/os-release | cut -d'"' -f2 2>/dev/null || echo "Unknown")
        KERNEL_VERSION=$(uname -r)
        HOSTNAME=$(hostname)
        UPTIME=$(uptime -p)
        UPTIME_SINCE=$(uptime -s)
        UPDATE_TIME=$(cat /var/log/apt/history.log 2>/dev/null | grep 'End-Date' | tail -1 | cut -c12- || echo "N/A")
        CPU_INFO=$(lscpu | grep "Имя модели" | cut -d':' -f2 | xargs 2>/dev/null || echo "N/A")
        CPU_CORES=$(nproc)
        TOTAL_MEM=$(free -h | awk '/^Mem:/ {print $2}')
        TOTAL_DISK=$(df -h / | awk 'NR==2 {print $2}')
        PUBLIC_IP=$(curl -s https://api.ipify.org 2>/dev/null || echo "N/A")
        LOAD_AVERAGE=$(uptime | awk -F'load average:' '{print $2}' | xargs)

        print_info "Имя хоста" "$HOSTNAME"
        print_info "Операционная система" "$OS_INFO"
        print_info "Версия ядра" "$KERNEL_VERSION"
        print_info "Время работы" "$UPTIME (since $UPTIME_SINCE)"
        print_info "Время последнего обновления системы" "$UPDATE_TIME"
        print_info "Модель ЦПУ" "$CPU_INFO"
        print_info "Ядра ЦПУ" "$CPU_CORES"
        print_info "Общая память" "$TOTAL_MEM"
        print_info "Общее дисковое пространство" "$TOTAL_DISK"
        print_info "Публичный IP" "$PUBLIC_IP"
        print_info "Load Average" "$LOAD_AVERAGE"
        ;;

    *)
        echo -e "${YELLOW}Сбор системной информации для $OS_FAMILY пока упрощён${NC}"
        print_info "Имя хоста" "$(hostname)"
        print_info "Операционная система" "$(grep PRETTY_NAME /etc/os-release | cut -d'"' -f2 2>/dev/null || echo "$OS_FAMILY")"
        print_info "Версия ядра" "$(uname -r)"
        ;;
esac

echo "" >> "$REPORT_FILE"

# =============================================
# Security Audit Results — ПОЛНЫЕ ПРОВЕРКИ ДЛЯ DEBIAN
# =============================================
print_header "Security Audit Results"

case $OS_FAMILY in
    DEBIAN)
        echo -e "${GREEN}Выполняются все проверки безопасности для Astra/Debian...${NC}"

        # System Restart
        if [ -f /var/run/reboot-required ]; then
            check_security "System Restart" "WARN" "Системе необходима перезагрузка для применения обновлений"
        else
            check_security "System Restart" "PASS" "Перезагрузка не требуется"
        fi

        # SSH Root Login
        SSH_CONFIG_OVERRIDES=$(grep "^Include" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
        if [ -n "$SSH_CONFIG_OVERRIDES" ] && [ -d "$(dirname "$SSH_CONFIG_OVERRIDES")" ]; then
            SSH_ROOT=$(grep "^PermitRootLogin" "$SSH_CONFIG_OVERRIDES" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
        else
            SSH_ROOT=$(grep "^PermitRootLogin" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
        fi
        [ -z "$SSH_ROOT" ] && SSH_ROOT="prohibit-password"

        if [ "$SSH_ROOT" = "no" ]; then
            check_security "SSH Root Login" "PASS" "Авторизация под root отключена в конфигурации SSH"
        else
            check_security "SSH Root Login" "FAIL" "Разрешен вход с правами суперпользователя через SSH - это представляет угрозу безопасности. Отключите его в /etc/ssh/sshd_config"
        fi

        # SSH Password Authentication
        if [ -n "$SSH_CONFIG_OVERRIDES" ] && [ -d "$(dirname "$SSH_CONFIG_OVERRIDES")" ]; then
            SSH_PASSWORD=$(grep "^PasswordAuthentication" "$SSH_CONFIG_OVERRIDES" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
        else
            SSH_PASSWORD=$(grep "^PasswordAuthentication" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
        fi
        [ -z "$SSH_PASSWORD" ] && SSH_PASSWORD="yes"

        if [ "$SSH_PASSWORD" = "no" ]; then
            check_security "SSH Password Auth" "PASS" "Логин по паролю отключен для SSH, используется аутентификация по ключу"
        else
            check_security "SSH Password Auth" "FAIL" "Логин по паролю включен для SSH - рассмотрите возможность использования аутентификации только на основе ключа"
        fi

        # SSH Port
        UNPRIVILEGED_PORT_START=$(sysctl -n net.ipv4.ip_unprivileged_port_start 2>/dev/null || echo "1024")
        SSH_PORT=""
        if [ -n "$SSH_CONFIG_OVERRIDES" ] && [ -d "$(dirname "$SSH_CONFIG_OVERRIDES")" ]; then
            SSH_PORT=$(grep "^Port" "$SSH_CONFIG_OVERRIDES" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
        else
            SSH_PORT=$(grep "^Port" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
        fi
        [ -z "$SSH_PORT" ] && SSH_PORT="22"

        if [ "$SSH_PORT" = "22" ]; then
            check_security "SSH Port" "WARN" "Используется порт по умолчанию 22 - рассмотрите возможность перехода на нестандартный порт"
        elif [ "$SSH_PORT" -ge "$UNPRIVILEGED_PORT_START" ]; then
            check_security "SSH Port" "FAIL" "Используется непривилегированный порт $SSH_PORT - используйте порт меньший чем $UNPRIVILEGED_PORT_START"
        else
            check_security "SSH Port" "PASS" "Используется нестандартный порт $SSH_PORT, что помогает предотвратить автоматическую атаку"
        fi

        # Firewall Status
        check_firewall_status() {
            if command -v ufw >/dev/null 2>&1; then
                if ufw status | grep -qw "active"; then
                    check_security "Firewall Status (UFW)" "PASS" "UFW firewall активен и защищает систему"
                    UFW_STATUS=$(sudo ufw status 2>/dev/null)
                    RULE_COUNT=$(echo "$UFW_STATUS" | grep -c '^[0-9]' || echo "0")
                    echo -e "${GRAY}  └─ Правила: ${RULE_COUNT}${NC}"
                    printf "%s\n" "$UFW_STATUS" >> "$REPORT_FILE"
                else
                    check_security "Firewall Status (UFW)" "FAIL" "UFW firewall не активен и система подвержена сетевым атакам"
                fi
            elif command -v iptables >/dev/null 2>&1; then
                if iptables -L -n | grep -q "Chain INPUT"; then
                    check_security "Firewall Status (iptables)" "PASS" "Правила iptables активны и защищают систему"
                    iptables_summary >> "$REPORT_FILE"
                else
                    check_security "Firewall Status (iptables)" "FAIL" "Правила iptables не найдены"
                fi
            else
                check_security "Firewall Status" "FAIL" "В системе не установлено распознанное средство брандмауэра"
            fi
        }
        check_firewall_status

        # Unattended Upgrades
        if dpkg -l | grep -q "unattended-upgrades"; then
            check_security "Unattended Upgrades" "PASS" "Обновления безопасности установлены"
        else
            check_security "Unattended Upgrades" "FAIL" "Автоматические обновления безопасности не установлены"
        fi

        # Intrusion Prevention (Fail2ban / CrowdSec)
        IPS_INSTALLED=0
        IPS_ACTIVE=0
        if dpkg -l | grep -q "fail2ban"; then IPS_INSTALLED=1; systemctl is-active fail2ban >/dev/null 2>&1 && IPS_ACTIVE=1; fi
        if dpkg -l | grep -q "crowdsec"; then IPS_INSTALLED=1; systemctl is-active crowdsec >/dev/null 2>&1 && IPS_ACTIVE=1; fi

        case "$IPS_INSTALLED$IPS_ACTIVE" in
            "11") check_security "Intrusion Prevention" "PASS" "Fail2ban или CrowdSec установлены и запущены" ;;
            "10") check_security "Intrusion Prevention" "WARN" "Fail2ban или CrowdSec установлены, но не запущены" ;;
            *)    check_security "Intrusion Prevention" "FAIL" "Система предотвращения вторжений не установлена" ;;
        esac

        # Failed Logins
        LOG_FILE="/var/log/auth.log"
        if [ -f "$LOG_FILE" ]; then
            FAILED_LOGINS=$(grep -c "Failed password" "$LOG_FILE" 2>/dev/null || echo 0)
        else
            FAILED_LOGINS=0
        fi
        FAILED_LOGINS=$((10#${FAILED_LOGINS:-0}))

        if [ "$FAILED_LOGINS" -lt 10 ]; then
            check_security "Failed Logins" "PASS" "Только $FAILED_LOGINS неудачных попыток входа"
        elif [ "$FAILED_LOGINS" -lt 50 ]; then
            check_security "Failed Logins" "WARN" "$FAILED_LOGINS неудачных попыток входа - может указывать на попытку взлома"
        else
            check_security "Failed Logins" "FAIL" "$FAILED_LOGINS неудачных попыток входа - возможно работает брутфорс"
        fi

        # System Updates
        UPDATES=$(apt-get -s upgrade 2>/dev/null | grep -P '^\d+ upgraded' | cut -d" " -f1 || echo 0)
        if [ "$UPDATES" -eq 0 ]; then
            check_security "System Updates" "PASS" "Все пакеты обновлены"
        else
            check_security "System Updates" "FAIL" "$UPDATES доступны обновления - система может быть уязвима"
        fi

        # Running Services
        SERVICES=$(systemctl list-units --type=service --state=running | grep -c "loaded active running" || echo 0)
        if [ "$SERVICES" -lt 20 ]; then
            check_security "Running Services" "PASS" "Запущено минимальное количество сервисов ($SERVICES)"
        elif [ "$SERVICES" -lt 40 ]; then
            check_security "Running Services" "WARN" "$SERVICES сервисов запущено - увеличена поверхность атаки"
        else
            check_security "Running Services" "FAIL" "Слишком много сервисов запущено ($SERVICES)"
        fi

        # Disk Usage
        DISK_USAGE=$(df -h / | awk 'NR==2 {print int($5)}')
        DISK_USED=$(df -h / | awk 'NR==2 {print $3}')
        DISK_TOTAL=$(df -h / | awk 'NR==2 {print $2}')
        DISK_AVAIL=$(df -h / | awk 'NR==2 {print $4}')
        if [ "$DISK_USAGE" -lt 50 ]; then
            check_security "Disk Usage" "PASS" "На диске достаточно свободного места (${DISK_USAGE}% используется)"
        elif [ "$DISK_USAGE" -lt 80 ]; then
            check_security "Disk Usage" "WARN" "Повышенное заполнение диска (${DISK_USAGE}% используется)"
        else
            check_security "Disk Usage" "FAIL" "Критическая загрузка дискового пространства (${DISK_USAGE}% используется)"
        fi

        # Memory Usage
        MEM_USAGE=$(free | awk '/^Mem:/ {printf "%.0f", $3/$2 * 100}')
        MEM_USED=$(free -h | awk '/^Mem:/ {print $3}')
        MEM_TOTAL=$(free -h | awk '/^Mem:/ {print $2}')
        MEM_AVAIL=$(free -h | awk '/^Mem:/ {print $7}')
        if [ "$MEM_USAGE" -lt 50 ]; then
            check_security "Memory Usage" "PASS" "Достаточно свободной ОЗУ (${MEM_USAGE}% используется)"
        elif [ "$MEM_USAGE" -lt 80 ]; then
            check_security "Memory Usage" "WARN" "Повышенная загрузка ОЗУ (${MEM_USAGE}% используется)"
        else
            check_security "Memory Usage" "FAIL" "Критическая загрузка ОЗУ (${MEM_USAGE}% используется)"
        fi

        # CPU Usage
        CPU_USAGE=$(top -bn1 | grep "Cpu(s)" | awk '{print int($2)}')
        CPU_IDLE=$(top -bn1 | grep "Cpu(s)" | awk '{print int($8)}')
        CPU_LOAD=$(uptime | awk -F'load average:' '{ print $2 }' | awk -F',' '{ print $1 }' | tr -d ' ')
        if [ "$CPU_USAGE" -lt 50 ]; then
            check_security "CPU Usage" "PASS" "Нормальное использование ЦП (${CPU_USAGE}% используется)"
        elif [ "$CPU_USAGE" -lt 80 ]; then
            check_security "CPU Usage" "WARN" "Повышенное потребление ЦП (${CPU_USAGE}% используется)"
        else
            check_security "CPU Usage" "FAIL" "Критическая загрузка ЦП (${CPU_USAGE}% используется)"
        fi

        # Sudo Logging
        if grep -q "^Defaults.*logfile" /etc/sudoers 2>/dev/null; then
            check_security "Sudo Logging" "PASS" "Команды sudo регистрируются в журнале"
        else
            check_security "Sudo Logging" "FAIL" "Команды sudo не регистрируются в журнале"
        fi

        # Password Policy
        if [ -f "/etc/security/pwquality.conf" ] && grep -q "minlen.*12" /etc/security/pwquality.conf 2>/dev/null; then
            check_security "Password Policy" "PASS" "Применяется политика строгих паролей"
        else
            check_security "Password Policy" "FAIL" "Политика паролей не настроена или слишком слабая"
        fi

        # Suspicious SUID Files
        SUID_FILES=$(find / -type f -perm -4000 2>/dev/null | grep -v -E '^/usr/bin/|^/bin/|^/sbin/|^/usr/sbin/|^/usr/lib' | wc -l)
        if [ "$SUID_FILES" -eq 0 ]; then
            check_security "SUID Files" "PASS" "Подозрительных SUID-файлов не обнаружено"
        else
            check_security "SUID Files" "WARN" "Найдено $SUID_FILES подозрительных SUID-файлов за пределами стандартных директорий"
        fi

        echo -e "${GREEN}Все проверки безопасности для DEBIAN/Astra завершены.${NC}"
        ;;

    RHEL|ARCH)
        echo -e "${YELLOW}Проверки безопасности для $OS_FAMILY пока не реализованы${NC}"
        check_security "OS Support" "WARN" "Полная поддержка $OS_FAMILY будет добавлена позже"
        ;;
esac

echo -e "\n${GREEN}${BOLD}Аудит успешно завершен!${NC}"
echo -e "Полный отчёт сохранён в файле: ${BOLD}$REPORT_FILE${NC}"
