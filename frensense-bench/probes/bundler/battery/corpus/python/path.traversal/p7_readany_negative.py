import acme_files
from werkzeug.utils import secure_filename
from flask import request

def get():
    n = secure_filename(request.args.get('n'))
    return acme_files.read_any(n)
