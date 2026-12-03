
# HEALTHSHIELD
# A Beginner-Friendly Cybersecurity Project
# For Health Education and Health Promotion

import hashlib

# Sample health programme records
records = [
    {
        "id": 1,
        "programme": "Malaria Prevention",
        "information": "Community malaria awareness campaign"
    },
    {
        "id": 2,
        "programme": "Maternal Health",
        "information": "Maternal health education programme"
    },
    {
        "id": 3,
        "programme": "HIV Awareness",
        "information": "HIV prevention education campaign"
    },
    {
        "id": 4,
        "programme": "Vaccination",
        "information": "Community vaccination awareness"
    }
]

# Staff roles and permissions
users = {
    "admin": "Administrator",
    "educator": "Health Educator",
    "officer": "Programme Officer"
}

# Track failed login attempts
failed_attempts = 0


def view_records():
    print("\n--- HEALTH PROGRAMME RECORDS ---")

    for record in records:
        print("ID:", record["id"])
        print("Programme:", record["programme"])
        print("Information:", record["information"])
        print("------------------------")


def check_access():
    print("\n--- ACCESS CONTROL ---")

    username = input("Enter username (admin, educator, officer): ").lower()

    if username in users:
        print("Access granted!")
        print("User role:", users[username])
    else:
        print("Access denied!")
        print("Unauthorised user detected.")


def login_monitor():
    global failed_attempts

    print("\n--- LOGIN SECURITY CHECK ---")

    attempts = int(input("Enter number of failed login attempts: "))

    if attempts >= 3:
        print("WARNING: Suspicious login activity detected!")
    else:
        print("No suspicious login activity detected.")

    failed_attempts = attempts


def check_data_integrity():
    print("\n--- DATA INTEGRITY CHECK ---")

    original_text = input("Enter original health information: ")
    changed_text = input("Enter text to compare: ")

    original_hash = hashlib.sha256(
        original_text.encode()
    ).hexdigest()

    changed_hash = hashlib.sha256(
        changed_text.encode()
    ).hexdigest()

    if original_hash == changed_hash:
        print("Data is unchanged.")
    else:
        print("WARNING: Data has been changed!")


def awareness_tips():
    print("\n--- CYBERSECURITY AWARENESS ---")

    tips = [
        "Use strong passwords.",
        "Never share patient information without permission.",
        "Lock computers when leaving your desk.",
        "Avoid suspicious email links.",
        "Only access information needed for your work.",
        "Report suspicious computer activity."
    ]

    for tip in tips:
        print("-", tip)


# MAIN PROGRAM
print("================================")
print("       WELCOME TO HEALTHSHIELD")
print("================================")
print("Cybersecurity for Health Promotion")

while True:

    print("\nMAIN MENU")
    print("1. View Health Programme Records")
    print("2. Check User Access")
    print("3. Detect Suspicious Login Activity")
    print("4. Check Data Integrity")
    print("5. Cybersecurity Awareness Tips")
    print("6. Exit")

    choice = input("\nSelect an option (1-6): ")

    if choice == "1":
        view_records()

    elif choice == "2":
        check_access()

    elif choice == "3":
        login_monitor()

    elif choice == "4":
        check_data_integrity()

    elif choice == "5":
        awareness_tips()

    elif choice == "6":
        print("Thank you for using HealthShield!")
        print("Protecting health information matters.")
        break

    else:
        print("Invalid option. Please try again.")
