#!/usr/bin/env python3
"""
Database Setup for Multi-User RSA Application
Creates and manages PostgreSQL database for user credentials and RSA keys
For EECE 455 - Cryptography and Network Security
"""

import psycopg2
from psycopg2 import sql, errors
import json
from typing import Optional, Dict, List, Tuple

class RSADatabase:
    """Manages PostgreSQL database for RSA application users and keys"""
    
    def __init__(self, host: str = "localhost", port: int = 5432, 
                 user: str = "khldnsser", password: str = "", 
                 database: str = "RSA"):
        """
        Initialize database connection parameters
        
        Args:
            host: PostgreSQL server host
            port: PostgreSQL server port
            user: Database user
            password: Database password
            database: Database name
        """
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.database = database
        self.conn = None
        self.cursor = None
    
    def connect(self):
        """Establish database connection"""
        try:
            self.conn = psycopg2.connect(
                host=self.host,
                port=self.port,
                user=self.user,
                password=self.password,
                database=self.database
            )
            self.cursor = self.conn.cursor()
        except psycopg2.OperationalError as e:
            print(f"✗ Error connecting to database: {e}")
            print(f"  Make sure PostgreSQL is running and database '{self.database}' exists")
            raise
    
    def close(self):
        """Close database connection"""
        if self.cursor:
            self.cursor.close()
        if self.conn:
            self.conn.close()
    
    def create_database(self):
        """
        Create the RSA database if it doesn't exist
        This requires connecting to the default 'postgres' database first
        """
        try:
            # Connect to default postgres database
            conn = psycopg2.connect(
                host=self.host,
                port=self.port,
                user=self.user,
                password=self.password,
                database="postgres"
            )
            conn.autocommit = True
            cursor = conn.cursor()
            
            # Check if database exists
            cursor.execute(
                "SELECT 1 FROM pg_database WHERE datname = %s",
                (self.database,)
            )
            exists = cursor.fetchone()
            
            if not exists:
                cursor.execute(sql.SQL("CREATE DATABASE {}").format(
                    sql.Identifier(self.database)
                ))
                print(f"✓ Database '{self.database}' created successfully")
            else:
                print(f"✓ Database '{self.database}' already exists")
            
            cursor.close()
            conn.close()
            
        except Exception as e:
            print(f"✗ Error creating database: {e}")
            raise
    
    def init_database(self):
        """
        Create database and Users table if they don't exist
        
        Table Schema:
        - username (VARCHAR, PRIMARY KEY): User's email address
        - password (VARCHAR): User's password (plain text for demo)
        - full_name (VARCHAR): User's full name
        - private_key (TEXT): JSON-serialized private key (d, n)
        - public_key (TEXT): JSON-serialized public key (e, n)
        """
        # First create the database if needed
        self.create_database()
        
        # Now connect to the RSA database and create table
        self.connect()
        
        create_table_query = """
        CREATE TABLE IF NOT EXISTS Users (
            username VARCHAR(255) PRIMARY KEY,
            password VARCHAR(255) NOT NULL,
            full_name VARCHAR(255) NOT NULL,
            private_key TEXT,
            public_key TEXT
        )
        """
        
        self.cursor.execute(create_table_query)
        self.conn.commit()
        print("✓ Users table created/verified")
        
        self.close()
    
    def add_user(self, username: str, password: str, full_name: str, 
                 private_key: Optional[Tuple[int, int]] = None,
                 public_key: Optional[Tuple[int, int]] = None) -> bool:
        """
        Add a new user to the database
        
        Args:
            username: User's email address (primary key)
            password: User's password
            full_name: User's full name
            private_key: Optional tuple (d, n) for private key
            public_key: Optional tuple (e, n) for public key
        
        Returns:
            True if user added successfully, False otherwise
        """
        self.connect()
        
        try:
            # Serialize keys to JSON if provided
            private_key_json = None
            public_key_json = None
            
            if private_key:
                private_key_json = json.dumps({"d": private_key[0], "n": private_key[1]})
            
            if public_key:
                public_key_json = json.dumps({"e": public_key[0], "n": public_key[1]})
            
            insert_query = """
            INSERT INTO Users (username, password, full_name, private_key, public_key)
            VALUES (%s, %s, %s, %s, %s)
            """
            
            self.cursor.execute(insert_query, (username, password, full_name, 
                                              private_key_json, public_key_json))
            self.conn.commit()
            print(f"✓ User '{username}' added successfully")
            return True
            
        except errors.UniqueViolation:
            self.conn.rollback()
            print(f"✗ Error: User '{username}' already exists")
            return False
        except Exception as e:
            self.conn.rollback()
            print(f"✗ Error adding user: {e}")
            return False
        finally:
            self.close()
    
    def get_user(self, username: str) -> Optional[Dict]:
        """
        Retrieve user information from database
        
        Args:
            username: User's email address
        
        Returns:
            Dictionary with user data or None if not found
        """
        self.connect()
        
        try:
            select_query = """
            SELECT username, password, full_name, private_key, public_key
            FROM Users WHERE username = %s
            """
            
            self.cursor.execute(select_query, (username,))
            result = self.cursor.fetchone()
            
            if result:
                user_data = {
                    "username": result[0],
                    "password": result[1],
                    "full_name": result[2],
                    "private_key": json.loads(result[3]) if result[3] else None,
                    "public_key": json.loads(result[4]) if result[4] else None
                }
                return user_data
            else:
                return None
                
        except Exception as e:
            print(f"✗ Error retrieving user: {e}")
            return None
        finally:
            self.close()
    
    def update_keys(self, username: str, private_key: Tuple[int, int], 
                    public_key: Tuple[int, int]) -> bool:
        """
        Update user's RSA keys
        
        Args:
            username: User's email address
            private_key: Tuple (d, n) for private key
            public_key: Tuple (e, n) for public key
        
        Returns:
            True if updated successfully, False otherwise
        """
        self.connect()
        
        try:
            # Serialize keys to JSON
            private_key_json = json.dumps({"d": private_key[0], "n": private_key[1]})
            public_key_json = json.dumps({"e": public_key[0], "n": public_key[1]})
            
            update_query = """
            UPDATE Users 
            SET private_key = %s, public_key = %s
            WHERE username = %s
            """
            
            self.cursor.execute(update_query, (private_key_json, public_key_json, username))
            self.conn.commit()
            
            if self.cursor.rowcount > 0:
                print(f"✓ Keys updated for user '{username}'")
                return True
            else:
                print(f"✗ User '{username}' not found")
                return False
                
        except Exception as e:
            self.conn.rollback()
            print(f"✗ Error updating keys: {e}")
            return False
        finally:
            self.close()
    
    def get_all_public_keys(self) -> List[Dict]:
        """
        Retrieve all users' public keys for the public key hub
        
        Returns:
            List of dictionaries containing username, full_name, and public_key
        """
        self.connect()
        
        try:
            select_query = """
            SELECT username, full_name, public_key
            FROM Users
            WHERE public_key IS NOT NULL
            """
            
            self.cursor.execute(select_query)
            results = self.cursor.fetchall()
            
            public_keys = []
            for row in results:
                public_keys.append({
                    "username": row[0],
                    "full_name": row[1],
                    "public_key": json.loads(row[2])
                })
            
            return public_keys
            
        except Exception as e:
            print(f"✗ Error retrieving public keys: {e}")
            return []
        finally:
            self.close()
    
    def delete_user(self, username: str) -> bool:
        """
        Delete a user from the database
        
        Args:
            username: User's email address
        
        Returns:
            True if deleted successfully, False otherwise
        """
        self.connect()
        
        try:
            delete_query = "DELETE FROM Users WHERE username = %s"
            self.cursor.execute(delete_query, (username,))
            self.conn.commit()
            
            if self.cursor.rowcount > 0:
                print(f"✓ User '{username}' deleted successfully")
                return True
            else:
                print(f"✗ User '{username}' not found")
                return False
                
        except Exception as e:
            self.conn.rollback()
            print(f"✗ Error deleting user: {e}")
            return False
        finally:
            self.close()
    
    def authenticate_user(self, username: str, password: str) -> Optional[Dict]:
        """
        Authenticate a user with username and password
        
        Args:
            username: User's email address
            password: User's password
        
        Returns:
            User data dictionary if authentication successful, None otherwise
        """
        user = self.get_user(username)
        
        if user and user["password"] == password:
            return user
        else:
            return None
    
    def list_all_users(self) -> List[Dict]:
        """
        List all users in the database (without private keys)
        
        Returns:
            List of dictionaries with username and full_name
        """
        self.connect()
        
        try:
            select_query = "SELECT username, full_name FROM Users"
            self.cursor.execute(select_query)
            results = self.cursor.fetchall()
            
            users = [{"username": row[0], "full_name": row[1]} for row in results]
            return users
            
        except Exception as e:
            print(f"✗ Error listing users: {e}")
            return []
        finally:
            self.close()


def main():
    """
    Demonstration of database functionality
    """
    print("=" * 60)
    print("RSA Database Setup - EECE 455")
    print("Using PostgreSQL")
    print("=" * 60)
    print()
    
    # Initialize database
    # Default connection: host=localhost, user=khldnsser (system user), no password
    # Modify these parameters as needed for your PostgreSQL setup
    db = RSADatabase(
        host="localhost",
        port=5432,
        user="khldnsser",
        password="",
        database="RSA"
    )
    
    try:
        db.init_database()
        print()
        
        # Example: Add sample users
        print("Adding sample users...")
        print("-" * 60)
        
        db.add_user(
            username="alice@example.com",
            password="password123",
            full_name="Alice Johnson"
        )
        
        db.add_user(
            username="bob@example.com",
            password="securepass456",
            full_name="Bob Smith"
        )
        print()
        
        # Example: Generate and store keys for Alice
        print("Generating RSA keys for Alice...")
        print("-" * 60)
        from RSA import rsa_generate_keys
        
        keys = rsa_generate_keys(bits=512)
        public_key = keys["public"]   # (e, n)
        private_key = keys["private"]  # (d, n)
        
        db.update_keys("alice@example.com", private_key, public_key)
        print()
        
        # Example: Retrieve user data
        print("Retrieving Alice's data...")
        print("-" * 60)
        alice = db.get_user("alice@example.com")
        if alice:
            print(f"Username: {alice['username']}")
            print(f"Full Name: {alice['full_name']}")
            print(f"Has Public Key: {alice['public_key'] is not None}")
            print(f"Has Private Key: {alice['private_key'] is not None}")
            if alice['public_key']:
                print(f"Public Key (e): {alice['public_key']['e']}")
                print(f"Public Key (n): {str(alice['public_key']['n'])[:50]}...")
        print()
        
        # Example: Get all public keys
        print("Public Key Hub - All Available Public Keys:")
        print("-" * 60)
        public_keys = db.get_all_public_keys()
        for user in public_keys:
            print(f"User: {user['full_name']} ({user['username']})")
            print(f"  Public Key (e): {user['public_key']['e']}")
            print(f"  Public Key (n): {str(user['public_key']['n'])[:50]}...")
            print()
        
        # List all users
        print("All registered users:")
        print("-" * 60)
        users = db.list_all_users()
        for user in users:
            print(f"- {user['full_name']} ({user['username']})")
        print()
        
        print("=" * 60)
        print("Database setup complete!")
        print(f"Database: {db.database} on {db.host}:{db.port}")
        print("=" * 60)
        
    except Exception as e:
        print(f"\n✗ Setup failed: {e}")
        print("\nMake sure PostgreSQL is installed and running.")
        print("You may need to adjust connection parameters in the code.")


if __name__ == "__main__":
    main()
