import os


def main():
    api_key = os.environ.get("API_KEY")
    if not api_key:
        print("Set API_KEY in your environment or a local .env file (never commit it).")
        return
    print("App running.")


if __name__ == "__main__":
    main()
