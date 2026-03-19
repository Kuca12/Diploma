#!/usr/bin/env bash

#Цвета для выводв 
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
GRAY='\033[0;90m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# время и дата для репорта
TIMESTAMP=$(date +"%d_%m_%Y_%H:%M")
REPORT_FILE="отчет по аудиту за ${TIMESTAMP}.txt"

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

# начало аудита
echo -e "${GREEN}${BOLD} Скрипт проведения аудита${NC}"
echo -e "${GRAY} начало аудита в $(date)${NC}\n"

echo "Скрипт проведения аудита" >> "$REPORT_FILE"
echo "начало аудита  $(date)" >> "$REPORT_FILE"
echo "================================" >> "$REPORT_FILE"

# секция с системнной ифоррмацией
print_header "Системная информация"

# сбор системной информаци
OS_INFO=$(grep PRETTY_NAME /etc/os-release | cut -d'"' -f2)
KERNEL_VERSION=$(uname -r)
HOSTNAME=$HOSTNAME
UPTIME=$(uptime -p)
UPDATE_TIME=$(cat /var/log/apt/history.log | grep 'End-Date' | tail -1 | cut -c12-)
UPTIME_SINCE=$(uptime -s)
CPU_INFO=$(lscpu | grep "Имя модели" | cut -d':' -f2 | xargs)
CPU_CORES=$(nproc)
TOTAL_MEM=$(free -h | awk '/^Mem:/ {print $2}')
TOTAL_DISK=$(df -h / | awk 'NR==2 {print $2}')
PUBLIC_IP=$(curl -s https://api.ipify.org)
LOAD_AVERAGE=$(uptime | awk -F'load average:' '{print $2}' | xargs)

# вывод систенмной информации
print_info "Имя хоста" "$HOSTNAME"
print_info "Операционная система" "$OS_INFO"
print_info "Версия ядра" "$KERNEL_VERSION"
print_info "Время работы" "$UPTIME (since $UPTIME_SINCE)"
print_info "Время последнего обновления системы" "$UPDATE_TIME" 
print_info "Модель ЦПУ" "$CPU_INFO"
print_info "Ядра ЦПУ" "$CPU_CORES"
print_info "Общая память" "$TOTAL_MEM"
print_info "Общее дисковое простравнство" "$TOTAL_DISK"
print_info "Публичный IP" "$PUBLIC_IP"
print_info "Load Average" "$LOAD_AVERAGE"

echo "" >> "$REPORT_FILE"

# секция с проверкой безопасности
print_header "Security Audit Results"

# функиция состовления отчета по трем состояниям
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

#фунция вывода iptables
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

# проверка системного uptime
UPTIME=$(uptime -p)
UPTIME_SINCE=$(uptime -s)
echo -e "\nSystem Uptime Information:" >> "$REPORT_FILE"
echo "Current uptime: $UPTIME" >> "$REPORT_FILE"
echo "System up since: $UPTIME_SINCE" >> "$REPORT_FILE"
echo "" >> "$REPORT_FILE"
echo -e "System Uptime: $UPTIME (since $UPTIME_SINCE)"

# Проверка необходимости перезагрузки
if [ -f /var/run/reboot-required ]; then
    check_security "System Restart" "WARN" "Системе необходима перезагрузка для применения обновлений"
else
    check_security "System Restart" "PASS" "Перезагрузка не требуется"
fi

# Проверка переопределения конфига SSH
SSH_CONFIG_OVERRIDES=$(grep "^Include" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')

# Проверка разрешен ли логин под пользователем root по SSH (с учетом всех конфигураций)
if [ -n "$SSH_CONFIG_OVERRIDES" ] && [ -d "$(dirname "$SSH_CONFIG_OVERRIDES")" ]; then
    SSH_ROOT=$(grep "^PermitRootLogin" $SSH_CONFIG_OVERRIDES /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
else
    SSH_ROOT=$(grep "^PermitRootLogin" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
fi
if [ -z "$SSH_ROOT" ]; then
    SSH_ROOT="prohibit-password"
fi
if [ "$SSH_ROOT" = "no" ]; then
    check_security "SSH Root Login" "PASS" "Авторизация под root отключена в конфигурции SSH"
else
    check_security "SSH Root Login" "FAIL" "Разрешен вход с правами суперпользователя через SSH - это представляет угрозу безопасности. Отключите его в /etc/ssh/sshd_config"
fi

# Проверка логина через SSH при помощи пароля (с учетом дополнительных конфигураций) 
if [ -n "$SSH_CONFIG_OVERRIDES" ] && [ -d "$(dirname "$SSH_CONFIG_OVERRIDES")" ]; then
    SSH_PASSWORD=$(grep "^PasswordAuthentication" $SSH_CONFIG_OVERRIDES /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
else
    SSH_PASSWORD=$(grep "^PasswordAuthentication" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
fi
if [ -z "$SSH_PASSWORD" ]; then
    SSH_PASSWORD="yes"
fi
if [ "$SSH_PASSWORD" = "no" ]; then
    check_security "SSH Password Auth" "PASS" "Логин по паролю отключен для SSH, используется аутентификация по ключу"
else
    check_security "SSH Password Auth" "FAIL" "Логин по паролю включен для SSH - рассмотрите возможность использования аутентификации только на основе ключа"
fi

# Проверка стандартного SSH порта
UNPRIVILEGED_PORT_START=$(sysctl -n net.ipv4.ip_unprivileged_port_start)
SSH_PORT=""
if [ -n "$SSH_CONFIG_OVERRIDES" ] && [ -d "$(dirname "$SSH_CONFIG_OVERRIDES")" ]; then
    SSH_PORT=$(grep "^Port" $SSH_CONFIG_OVERRIDES /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
else
    SSH_PORT=$(grep "^Port" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
fi
if [ -z "$SSH_PORT" ]; then
    SSH_PORT="22"
fi

if [ "$SSH_PORT" = "22" ]; then
    check_security "SSH Port" "WARN" "Используется порт по умолчанию 22 - рассмотрите возможность перехода на нестандартный порт"
elif [ "$SSH_PORT" -ge "$UNPRIVILEGED_PORT_START" ]; then
    check_security "SSH Port" "FAIL" "Используется непривилегированный порт $SSH_PORT -  используйте порт меньший чем $UNPRIVILEGED_PORT_START для лучшей безопасности"
else
    check_security "SSH Port" "PASS" "Используется нестандартный порт $SSH_PORT, что помогает предотвратить автоматическую атаку"
fi

# проверка статуса фаерфола
check_firewall_status() {
    if command -v ufw >/dev/null 2>&1; then
        if ufw status | grep -qw "active"; then
            check_security "Firewall Status (UFW)" "PASS" "UFW firewall активен и защищает систему"
            UFW_STATUS=$(sudo ufw status 2>/dev/null)
            UFW_STATS=$(sudo ufw status verbose 2>/dev/null)
            RULE_COUNT=$(echo "$UFW_STATS" | grep -c '^[0-9]')
            
            echo -e "${GRAY}  └─ Правила: ${RULE_COUNT}  "         
            printf "%s\n" "$UFW_STATUS" >> "$REPORT_FILE"
            
        else
            check_security "Firewall Status (UFW)" "FAIL" "UFW firewall не активен и система подверженна сететевым атакам"
        fi
        
    elif command -v firewall-cmd >/dev/null 2>&1; then
        if firewall-cmd --state 2>/dev/null | grep -q "running"; then
            check_security "Firewall Status (firewalld)" "PASS" "Firewalld активен и защищает систему"
        else
            check_security "Firewall Status (firewalld)" "FAIL" "Firewalld не активен и система подверженна сететевым атакам"
        fi
    elif command -v iptables >/dev/null 2>&1; then
        if iptables -L -n | grep -q "Chain INPUT"; then
            check_security "Firewall Status (iptables)" "PASS" "правила iptables активны и защиащат вашу систему"
        else
            check_security "Firewall Status (iptables)" "FAIL" "правила iptables не найдены - сисетема может быть уязвима"
        fi
    elif command -v nft >/dev/null 2>&1; then
        if nft list ruleset | grep -q "table"; then
            check_security "Firewall Status (nftables)" "PASS" "правила nftables активны и защищают систему"
        else
            check_security "Firewall Status (nftables)" "FAIL" "правила nftables не найдены - сисетема может быть уязвима"
        fi
    else
        check_security "Firewall Status" "FAIL" "В этой системе не установлено ни одного распознанного средства брандмауэра"
    fi
}

# функция провеки фаервола
check_firewall_status
# проверка автоматических обновлений
if dpkg -l | grep -q "unattended-upgrades"; then
    check_security "Unattended Upgrades" "PASS" "Обновления безопасности установленны"
else
    check_security "Unattended Upgrades" "FAIL" "Автоматические обновления безопасности не установленны - в системе отстутвуют важные обновления"
fi

# Провквка наличия системы предотвращения вторжения (Fail2ban or CrowdSec)
IPS_INSTALLED=0
IPS_ACTIVE=0

if dpkg -l | grep -q "fail2ban"; then
    IPS_INSTALLED=1
    systemctl is-active fail2ban >/dev/null 2>&1 && IPS_ACTIVE=1
fi

# проверка запущенного docker контейнера fail2ban
if command -v docker >/dev/null 2>&1; then
    if systemctl is-active --quiet docker; then
        if docker ps -a | awk '{print $2}' | grep "fail2ban" >/dev/null 2>&1; then
            IPS_INSTALLED=1
            docker ps | grep -q "fail2ban" && IPS_ACTIVE=1
        fi
    else
        check_security "Intrusion Prevention" "WARN" "Докер установленн, но не запущенн - нельзя проверить контейнер Fail2ban"
    fi
fi

if dpkg -l | grep -q "crowdsec"; then
    IPS_INSTALLED=1
    systemctl is-active crowdsec >/dev/null 2>&1 && IPS_ACTIVE=1
fi

# проверка запущенного docker контейнера crowdsec
if command -v docker >/dev/null 2>&1; then
    if systemctl is-active --quiet docker; then
        if docker ps -a | awk '{print $2}' | grep "crowdsec" >/dev/null 2>&1; then
            IPS_INSTALLED=1
            docker ps | grep -q "crowdsec" && IPS_ACTIVE=1
        fi
    else
        check_security "Intrusion Prevention" "WARN" "Докер установлен, но не запущен - нельзя проверить контейнер CrowdSec"
    fi
fi

case "$IPS_INSTALLED$IPS_ACTIVE" in
    "11") check_security "Intrusion Prevention" "PASS" "Fail2ban or CrowdSec установлены и запущены" ;;
    "10") check_security "Intrusion Prevention" "WARN" "Fail2ban or CrowdSec установлены, но не запущенны" ;;
    *)    check_security "Intrusion Prevention" "FAIL" "Сисетема предотвращения вторжнения (Fail2ban или CrowdSec) не установлена" ;;
esac

# Проверка неудачных попыток входа в систему
LOG_FILE="/var/log/auth.log"

if [ -f "$LOG_FILE" ]; then
    FAILED_LOGINS=$(grep -c "Failed password" "$LOG_FILE" 2>/dev/null || echo 0)
else
    FAILED_LOGINS=0
    check_security "Auth Log" "WARN" "Log файл $LOG_FILE не найден или нечитаем. Предпологается, что 0 попыток входа закончились неудачей"
fi

# Проверка, что значение FAILED_LOGINS является числовым и удаление пробелов
FAILED_LOGINS=$(echo "$FAILED_LOGINS" | tr -d '[:space:]')
# Удаление нулей (если они есть)
FAILED_LOGINS=$((10#$FAILED_LOGINS)) # Используется арифметическая оценка, чтобы убедиться в правильности ее числового и форматного оформления.

if [ "$FAILED_LOGINS" -lt 10 ]; then
    check_security "Failed Logins" "PASS" "Только $FAILED_LOGINS неудачных попыток входа обнаружено"
elif [ "$FAILED_LOGINS" -lt 50 ]; then
    check_security "Failed Logins" "WARN" "$FAILED_LOGINS неудачных попыток входа обнаружено - может указывать на попытку взлома"
else
    check_security "Failed Logins" "FAIL" "$FAILED_LOGINS неудачных попыток входа обнаружено - возможно работает брутфорс"
fi

# Проверка обнолвлений в системе
UPDATES=$(apt-get -s upgrade 2>/dev/null | grep -P '^\d+ upgraded' | cut -d" " -f1)
if [ -z "$UPDATES" ]; then
    UPDATES=0
fi
if [ "$UPDATES" -eq 0 ]; then
    check_security "System Updates" "PASS" "Все пакеты обновлены"
else
    check_security "System Updates" "FAIL" "$UPDATES доступны обновления безопасности - сисетема может быть уязвима к неизвестным эксплойтам"
fi

# Провка запущенных сервисов
SERVICES=$(systemctl list-units --type=service --state=running | grep -c "loaded active running")
if [ "$SERVICES" -lt 20 ]; then
    check_security "Running Services" "PASS" "Запущенно минимальное количество сервисов ($SERVICES)"
elif [ "$SERVICES" -lt 40 ]; then
    check_security "Running Services" "WARN" "$SERVICES сервисов зпуещно - увеличена поверность атаки"
else
    check_security "Running Services" "FAIL" "Слишком много сервисов запущенно ($SERVICES) - значительно увеличена поверность атаки"
fi
SERVICES_LIST=$(systemctl list-units --type=service --state=running --plain --no-legend |
    awk '{print $1, $4}' |
    column -t)
    
    echo "$SERVICES_LIST" >> "$REPORT_FILE"

# Проверка портов
if command -v netstat >/dev/null 2>&1; then
    LISTENING_PORTS=$(netstat -tuln | grep LISTEN | awk '{print $4}')
elif command -v ss >/dev/null 2>&1; then
    LISTENING_PORTS=$(ss -tuln | grep LISTEN | awk '{print $5}')
else
    check_security "Port Scanning" "FAIL" "ни 'netstat', ни 'ss' не доступны на этой системе."
    LISTENING_PORTS=""
fi

# Обработка LISTENING_PORTS для извлечения уникальных общедоступных портов
if [ -n "$LISTENING_PORTS" ]; then
    PUBLIC_PORTS=$(echo "$LISTENING_PORTS" | awk -F':' '{print $NF}' | sort -n | uniq | tr '\n' ',' | sed 's/,$//')
    PORT_COUNT=$(echo "$PUBLIC_PORTS" | tr ',' '\n' | wc -w)
    INTERNET_PORTS=$(echo "$PUBLIC_PORTS" | tr ',' '\n' | wc -w)

    if [ "$PORT_COUNT" -lt 10 ] && [ "$INTERNET_PORTS" -lt 3 ]; then
        check_security "Port Security" "PASS" "Хорошая конфигурация (Total: $PORT_COUNT, Public: $INTERNET_PORTS accessible ports): $PUBLIC_PORTS"
    elif [ "$PORT_COUNT" -lt 20 ] && [ "$INTERNET_PORTS" -lt 5 ]; then
        check_security "Port Security" "WARN" "Рекомендуется пересмотр (Total: $PORT_COUNT, Public: $INTERNET_PORTS accessible ports): $PUBLIC_PORTS"
    else
        check_security "Port Security" "FAIL" "High exposure (Total: $PORT_COUNT, Public: $INTERNET_PORTS accessible ports): $PUBLIC_PORTS"
    fi
else
    check_security "Port Scanning" "WARN" "Не достурны утелиты сканирования портов, Устнрвите 'ss' или 'netstat'"
fi

# Функция для форматирования сообщения с соответствующим отступом для файла отчета
format_for_report() {
    local message="$1"
    echo "$message" >> "$REPORT_FILE"
}

# проверка использования диска
DISK_TOTAL=$(df -h / | awk 'NR==2 {print $2}')
DISK_USED=$(df -h / | awk 'NR==2 {print $3}')
DISK_AVAIL=$(df -h / | awk 'NR==2 {print $4}')
DISK_USAGE=$(df -h / | awk 'NR==2 {print int($5)}')
if [ "$DISK_USAGE" -lt 50 ]; then
    check_security "Disk Usage" "PASS" "На диске достаточно свобочного места (${DISK_USAGE}% используется - используется: ${DISK_USED} из ${DISK_TOTAL}, Доступно: ${DISK_AVAIL})"
elif [ "$DISK_USAGE" -lt 80 ]; then
    check_security "Disk Usage" "WARN" "Повышенное заполнение диска (${DISK_USAGE}% используется - используется ${DISK_USED} из ${DISK_TOTAL}, Доступно: ${DISK_AVAIL})"
else
    check_security "Disk Usage" "FAIL" "Критическая заргузка дискового пространства (${DISK_USAGE}% используется - используется: ${DISK_USED} из ${DISK_TOTAL}, Доступно: ${DISK_AVAIL})"
fi

# Провека испотзование ОЗУ
MEM_TOTAL=$(free -h | awk '/^Mem:/ {print $2}')
MEM_USED=$(free -h | awk '/^Mem:/ {print $3}')
MEM_AVAIL=$(free -h | awk '/^Mem:/ {print $7}')
MEM_USAGE=$(free | awk '/^Mem:/ {printf "%.0f", $3/$2 * 100}')
if [ "$MEM_USAGE" -lt 50 ]; then
    check_security "Memory Usage" "PASS" "Достаточно свобободной ОЗУ доступно (${MEM_USAGE}% используется - используется: ${MEM_USED} из ${MEM_TOTAL}, Доступно: ${MEM_AVAIL})"
elif [ "$MEM_USAGE" -lt 80 ]; then
    check_security "Memory Usage" "WARN" "Повышенное загрузка ОЗУ (${MEM_USAGE}% используется - используется: ${MEM_USED} из ${MEM_TOTAL}, Доступно: ${MEM_AVAIL})"
else
    check_security "Memory Usage" "FAIL" "Критическая загрузка ОЗУ (${MEM_USAGE}% используется - используется: ${MEM_USED} из ${MEM_TOTAL}, Доступно: ${MEM_AVAIL})"
fi

# Проверка использования ЦП
CPU_CORES=$(nproc)
CPU_USAGE=$(top -bn1 | grep "Cpu(s)" | awk '{print int($2)}')
CPU_IDLE=$(top -bn1 | grep "Cpu(s)" | awk '{print int($8)}')
CPU_LOAD=$(uptime | awk -F'load average:' '{ print $2 }' | awk -F',' '{ print $1 }' | tr -d ' ')
if [ "$CPU_USAGE" -lt 50 ]; then
    check_security "CPU Usage" "PASS" "Нормальное ипользование ЦП (${CPU_USAGE}% используется, Простаивает: ${CPU_IDLE}%, Загрузка ЦП: ${CPU_LOAD}, Ядра ЦП ${CPU_CORES})"
elif [ "$CPU_USAGE" -lt 80 ]; then
    check_security "CPU Usage" "WARN" "Повышеное потребление ресурсов ЦП (${CPU_USAGE}% используется, Простаивает: ${CPU_IDLE}%, Загрузка ЦП: ${CPU_LOAD}, Ядра ЦП: ${CPU_CORES})"
else
    check_security "CPU Usage" "FAIL" "Критическая загрузка ЦП (${CPU_USAGE}% используется, Простаивает ${CPU_IDLE}%, Загрузка ЦП: ${CPU_LOAD}, Ядра ЦП: ${CPU_CORES})"
fi

# Проверка логирования коанд sudo
if grep -q "^Defaults.*logfile" /etc/sudoers; then
    check_security "Sudo Logging" "PASS" "Команды Sudo регистрируются в журнале для целей аудита"
else
    check_security "Sudo Logging" "FAIL" "Команды Sudo не регистрируются в журнале, что снижает возможности аудита"
fi

# Проверка политики паролей
if [ -f "/etc/security/pwquality.conf" ]; then
    if grep -q "minlen.*12" /etc/security/pwquality.conf; then
        check_security "Password Policy" "PASS" "Применяется политика строгого использования паролей"
    else
        check_security "Password Policy" "FAIL" "Политика слабых паролей - пароли могут быть слишком простыми"
    fi
else
    check_security "Password Policy" "FAIL" "Политика паролей не настроена - система принимает слабый пароли"
fi

# Проверка подозрительных SUID  файлов
COMMON_SUID_PATHS='^/usr/bin/|^/bin/|^/sbin/|^/usr/sbin/|^/usr/lib|^/usr/libexec'
KNOWN_SUID_BINS='ping$|sudo$|mount$|umount$|su$|passwd$|chsh$|newgrp$|gpasswd$|chfn$'

SUID_FILES=$(find / -type f -perm -4000 2>/dev/null | \
    grep -v -E "$COMMON_SUID_PATHS" | \
    grep -v -E "$KNOWN_SUID_BINS" | \
    wc -l)

if [ "$SUID_FILES" -eq 0 ]; then
    check_security "SUID Files" "PASS" "Подозрительных SUID-файлов не обнаружено - хорошая практика обеспечения безопасности"
else
    check_security "SUID Files" "WARN" "Найдены SUID-файлы $SUID_FILES за пределами стандартных местоположений"
fi

# Сколько минут назад файл НЕ должен был изменяться
MAX_AGE_MINUTES=1440          # например: 60 минут, 1440 = сутки и т.д.

LOG_FILE="/var/log/sudo.log"   # или /var/log/secure, /var/log/auth.log — зависит от системы

if [ ! -f "$LOG_FILE" ]; then
    check_security "Sudo Log Activity" "WARN" "Файл $LOG_FILE не найден"
elif [ ! -r "$LOG_FILE" ]; then
    check_security "Sudo Log Activity" "FAIL" "Нет прав на чтение $LOG_FILE"
else
    # stat -c %Y → секунды с эпохи (mtime)
    mtime=$(stat -c %Y "$LOG_FILE" 2>/dev/null)
    now=$(date +%s)

    age_seconds=$((now - mtime))
    age_minutes=$((age_seconds / 60))

    if [ $age_seconds -gt $((MAX_AGE_MINUTES * 60)) ]; then
        check_security "Sudo Log Activity" "PASS" "sudo.log не изменялся уже ${age_minutes} минут (> $MAX_AGE_MINUTES мин)"
    else
        check_security "Sudo Log Activity" "WARN" "sudo.log изменялся недавно (${age_minutes} минут назад)"
    fi
fi

# Добавляет информацию в отчет по аудиту
echo "================================" >> "$REPORT_FILE"
echo "Общая системная информация" >> "$REPORT_FILE"
echo "Имя хоста: $(hostname)" >> "$REPORT_FILE"
echo "Ядро: $(uname -r)" >> "$REPORT_FILE"
echo "ОС: $(grep PRETTY_NAME /etc/os-release | cut -d'"' -f2)" >> "$REPORT_FILE"
echo "ЦП ядра: $(nproc)" >> "$REPORT_FILE"
echo "Время последнего обновления системы" "$UPDATE_TIME"  >> "$REPORT_FILE"
echo "Всего памяти: $(free -h | awk '/^Mem:/ {print $2}')" >> "$REPORT_FILE"
echo "Всего простравнства на диске: $(df -h / | awk 'NR==2 {print $2}')" >> "$REPORT_FILE"
iptables_summary >> "$REPORT_FILE"
echo "Сетевые адаптеры: " >> "$REPORT_FILE"
ip link show >> "$REPORT_FILE"
echo "DHCP серврер: $(dhclient -v eth0 2>&1 | grep -Eo 'DHCPACK.*from\s+([^\s]+)') " >> "$REPORT_FILE"
echo "Шлюз по умолчанию: $(ip route | grep default | head -n 1) " >> "$REPORT_FILE"
echo "Активыне пользователи: " >> "$REPORT_FILE"
w | awk '{print $1}' >> "$REPORT_FILE"
echo "================================" >> "$REPORT_FILE"

echo -e "Аудит завершен. Полный отчет в файле $REPORT_FILE"



ууу
