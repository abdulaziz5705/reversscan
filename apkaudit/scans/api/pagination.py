from rest_framework.pagination import PageNumberPagination


class ScanPagination(PageNumberPagination):
    """
    Page-number pagination that honours `?page_size=`.

    DRF's default ignores the parameter unless `page_size_query_param` is set, so
    a client asking for 200 findings silently received 50 and had no way to tell
    the difference from a short result. The cap keeps a request from pulling an
    entire findings table in one response.
    """

    page_size_query_param = "page_size"
    max_page_size = 500
