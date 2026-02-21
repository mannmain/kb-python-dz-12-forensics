#!/usr/bin/env python3
"""
Простой анализ DHCP дампа с использованием pyshark
ДЗ: Python для аналитиков ИБ: форензика
"""

import pyshark
import csv
from datetime import datetime


def analyze_dhcp(pcap_file):
    """
    Анализ DHCP пакетов из pcapng файла
    """
    print(f"[*] Начинаем анализ файла: {pcap_file}")
    print("[*] Ищем DHCP пакеты...")
    print("-" * 60)

    # Открываем файл для чтения
    cap = pyshark.FileCapture(pcap_file)

    # Списки для хранения результатов
    dhcp_packets = []
    ip_addresses = []
    mac_addresses = []

    packet_count = 0
    dhcp_count = 0

    # Анализируем каждый пакет
    for packet in cap:
        packet_count += 1

        # Проверяем, является ли пакет DHCP
        if hasattr(packet, 'dhcp'):
            dhcp_count += 1

            # Извлекаем информацию о пакете
            packet_info = {
                'номер': packet_count,
                'время': packet.sniff_time,
                'тип': 'DHCP'
            }

            # Извлекаем MAC адрес
            if hasattr(packet, 'eth'):
                packet_info['mac'] = packet.eth.src
                if packet.eth.src not in mac_addresses:
                    mac_addresses.append(packet.eth.src)

            # Извлекаем IP адрес (если есть)
            if hasattr(packet, 'ip'):
                packet_info['ip'] = packet.ip.src
                if packet.ip.src not in ip_addresses:
                    ip_addresses.append(packet.ip.src)

            # Извлекаем DHCP опции
            if hasattr(packet.dhcp, 'option_dhcp_message_type'):
                packet_info['dhcp_тип'] = packet.dhcp.option_dhcp_message_type

                # Расшифровка типа DHCP сообщения
                dhcp_types = {
                    '1': 'DHCP Discover',
                    '2': 'DHCP Offer',
                    '3': 'DHCP Request',
                    '4': 'DHCP Decline',
                    '5': 'DHCP ACK',
                    '6': 'DHCP NAK',
                    '7': 'DHCP Release',
                    '8': 'DHCP Inform'
                }

                msg_type = packet.dhcp.option_dhcp_message_type
                packet_info['dhcp_сообщение'] = dhcp_types.get(msg_type, f'Неизвестный тип ({msg_type})')

            # Извлекаем hostname (имя устройства)
            if hasattr(packet.dhcp, 'option_hostname'):
                packet_info['hostname'] = packet.dhcp.option_hostname

            # Сохраняем информацию о пакете
            dhcp_packets.append(packet_info)

            # Выводим информацию о найденном DHCP пакете
            print(f"\n[+] Найден DHCP пакет #{packet_info['номер']}")
            print(f"    Время: {packet_info['время']}")
            if 'mac' in packet_info:
                print(f"    MAC адрес: {packet_info['mac']}")
            if 'ip' in packet_info:
                print(f"    IP адрес: {packet_info['ip']}")
            if 'dhcp_сообщение' in packet_info:
                print(f"    Тип: {packet_info['dhcp_сообщение']}")
            if 'hostname' in packet_info:
                print(f"    Имя устройства: {packet_info['hostname']}")

    cap.close()

    # Итоговая статистика
    print("\n" + "=" * 60)
    print("РЕЗУЛЬТАТЫ АНАЛИЗА")
    print("=" * 60)
    print(f"Всего пакетов: {packet_count}")
    print(f"DHCP пакетов: {dhcp_count}")
    print(f"Уникальных MAC адресов: {len(mac_addresses)}")
    print(f"Уникальных IP адресов: {len(ip_addresses)}")

    # Выводим найденные адреса
    if mac_addresses:
        print("\nНайденные MAC адреса:")
        for mac in mac_addresses:
            print(f"  - {mac}")

    if ip_addresses:
        print("\nНайденные IP адреса:")
        for ip in ip_addresses:
            print(f"  - {ip}")

    # Сохраняем результаты в CSV файл
    save_to_csv(dhcp_packets)

    return dhcp_packets


def save_to_csv(packets, filename='dhcp_results.csv'):
    """
    Сохраняет результаты в CSV файл
    """
    if not packets:
        print("\n[!] Нет данных для сохранения")
        return

    # Определяем поля для CSV
    fieldnames = ['номер', 'время', 'mac', 'ip', 'dhcp_тип', 'dhcp_сообщение', 'hostname']

    with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()

        for packet in packets:
            # Заполняем все поля, даже если их нет в пакете
            row = {field: packet.get(field, '') for field in fieldnames}
            writer.writerow(row)

    print(f"\n[+] Результаты сохранены в файл: {filename}")


def create_simple_log(packets, filename='dhcp_log.txt'):
    """
    Создает простой текстовый лог с результатами
    """
    with open(filename, 'w', encoding='utf-8') as f:
        f.write("ЛОГ АНАЛИЗА DHCP ДАМПА\n")
        f.write("=" * 50 + "\n")
        f.write(f"Время анализа: {datetime.now()}\n")
        f.write(f"Всего DHCP пакетов: {len(packets)}\n\n")

        for packet in packets:
            f.write(f"Пакет #{packet['номер']}\n")
            f.write(f"  Время: {packet['время']}\n")
            if 'mac' in packet:
                f.write(f"  MAC: {packet['mac']}\n")
            if 'ip' in packet:
                f.write(f"  IP: {packet['ip']}\n")
            if 'dhcp_сообщение' in packet:
                f.write(f"  Тип: {packet['dhcp_сообщение']}\n")
            if 'hostname' in packet:
                f.write(f"  Hostname: {packet['hostname']}\n")
            f.write("-" * 30 + "\n")

    print(f"[+] Лог сохранен в файл: {filename}")


# Главная функция
if __name__ == "__main__":
    print("=" * 60)
    print("DHCP АНАЛИЗАТОР")
    print("=" * 60)

    # Анализируем файл
    results = analyze_dhcp('dhcp.pcapng')

    # Создаем текстовый лог
    create_simple_log(results)

    print("\n" + "=" * 60)
    print("АНАЛИЗ ЗАВЕРШЕН")
    print("=" * 60)
