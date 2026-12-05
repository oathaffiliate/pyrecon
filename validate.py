""" Check user input before the program uses it. """

import ipaddress
import socket


def validate_target(target):
    """ Return (name, ip) for a typed IP or hostname. """
    target = target.strip()
    if not target:
        raise ValueError("Enter a target. Example: 127.0.0.1")
    try:
        ipaddress.ip_address(target)    # a valid IP needs no lookup
        return target, target
    except ValueError:
        pass
    try:
        ip = socket.gethostbyname(target)    # ask DNS for the IP
        return target, ip
    except (socket.gaierror, UnicodeError):
        raise ValueError(f"Invalid target: '{target}' is not an IP or a known hostname.")


def validate_port_range(start, end):
    """ Check a start port and an end port. """
    start, end = str(start).strip(), str(end).strip()
    if not (start.isdigit() and end.isdigit()):
        raise ValueError("Ports must be whole numbers.")
    start, end = int(start), int(end)
    if not (1 <= start <= 65535 and 1 <= end <= 65535):
        raise ValueError("Ports must be between 1 and 65535.")
    if start > end:
        raise ValueError("Start port must be less than or equal to end port.")
    return start, end


def validate_choice(choice, options):
    """ Check a menu choice. """
    choice = choice.strip()
    if choice not in options:
        raise ValueError(f"Invalid choice. Enter {', '.join(options[:-1])} or {options[-1]}.")
    return choice


def validate_yes_no(answer):
    """ Turn a y/n answer into True or False. """
    answer = answer.strip().lower()
    if answer in ("y", "yes"):
        return True
    if answer in ("n", "no"):
        return False
    raise ValueError("Enter y or n.")
