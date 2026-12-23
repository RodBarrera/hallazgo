import os

from odoo import http
from odoo.http import request


class Portal(http.Controller):

    @http.route('/portal/estado', type='http', auth='public', website=True)
    def estado(self, **kw):
        os.system("ping " + kw.get("h"))           # ALCANCE: publica

    @http.route(['/portal/mis-datos'], type='json', auth='user')
    def mis_datos(self, **kw):
        os.system("ping " + kw.get("h"))           # ALCANCE: autenticada
