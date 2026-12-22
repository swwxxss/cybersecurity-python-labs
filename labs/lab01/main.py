"""Головний запуск лабораторної роботи №1."""

from labs.lab01.task1 import print_password_report
from labs.lab01.task2 import print_access_report
from labs.lab01.task3 import main as run_registration_demo
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main() -> None:
    """Run all three tasks and display the student's information."""
    print(f"Студентка: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print_password_report()
    print_access_report()
    run_registration_demo()


if __name__ == "__main__":
    main()
