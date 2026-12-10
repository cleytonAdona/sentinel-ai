import os
import subprocess
import pickle
import hashlib


def evaluate_expression(expression):

    return eval(expression)


def execute_expression(expression):

    exec(expression)


def run_command(command):

    subprocess.run(command, shell=True)


def deserialize_data(data):

    return pickle.loads(data)


def calculate_hash(data):

    return hashlib.md5(data).hexdigest()


def find_user(cursor, user_id):

    cursor.execute(
        f"SELECT * FROM users WHERE id={user_id}"
    )