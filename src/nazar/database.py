
import os

import psycopg
from dotenv import load_dotenv

# Load environment variables from the project's .env file
load_dotenv()


def get_connection():
    """Create and return a PostgreSQL database connection."""

    try:
        connection = psycopg.connect(
            host=os.getenv("DB_HOST"),
            port=os.getenv("DB_PORT"),
            dbname=os.getenv("DB_NAME"),
            user=os.getenv("DB_USER"),
            password=os.getenv("DB_PASSWORD")
        )

        return connection

    except psycopg.Error as error:
        print(f"Database connection failed: {error}")
        raise


if __name__ == "__main__":
    try:
        with get_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_database(), version();")
                result = cursor.fetchone()

                print("Database connection successful!")
                print("Database:", result[0])
                print("PostgreSQL:", result[1])

    except Exception as error:
        print("Connection test failed:", error)
