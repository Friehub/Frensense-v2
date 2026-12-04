import acme_db
def view(request):
    acme_db.run_raw(request.GET['q'])
