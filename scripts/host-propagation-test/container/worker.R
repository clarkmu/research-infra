# RI-2 long-lived R worker (unprivileged, inside disposable test containers).
# Reads fixed-operation JSON requests from /srv/scratch/ctl/r.req; no eval of request text.
suppressMessages(library(jsonlite))
ctl <- "/srv/scratch/ctl"
req_p <- file.path(ctl, "r.req")
resp_p <- file.path(ctl, "r.resp")
started <- as.numeric(Sys.time())
last <- -1

respond <- function(seq, t0, res) {
  tmp <- paste0(resp_p, ".tmp")
  writeLines(toJSON(list(seq = seq, t_start = t0, t_end = as.numeric(Sys.time()), result = res),
                    auto_unbox = TRUE, digits = NA, null = "null"), tmp)
  file.rename(tmp, resp_p)
}

safe <- function(expr) tryCatch(c(list(ok = TRUE), expr), error = function(e) list(ok = FALSE, error = conditionMessage(e)),
                                 warning = function(w) list(ok = FALSE, error = conditionMessage(w)))

handle <- function(req) {
  a <- req$args
  switch(req$op,
    ping = list(pid = Sys.getpid(), started = started),
    listdir = safe(list(entries = sort(list.files(a$p, all.files = TRUE, no.. = TRUE)))),
    read_csv = safe({ d <- read.csv(a$p); list(rows = nrow(d), value_sum = sum(d$value)) }),
    write = safe({ writeLines(a$data, a$p); list(written = TRUE) }),
    wait_exists = {
      t0 <- Sys.time(); seen <- FALSE
      while (as.numeric(Sys.time() - t0, units = "secs") < a$timeout) {
        if (file.exists(a$p)) { seen <- TRUE; break }
        Sys.sleep(0.001)
      }
      list(seen = seen, t = as.numeric(Sys.time()), waited = as.numeric(Sys.time() - t0, units = "secs"))
    },
    list(error = paste("unknown op", req$op)))
}

repeat {
  req <- tryCatch(fromJSON(req_p), error = function(e) NULL, warning = function(w) NULL)
  if (is.null(req) || identical(req$seq, last)) { Sys.sleep(0.002); next }
  last <- req$seq
  t0 <- as.numeric(Sys.time())
  res <- tryCatch(handle(req), error = function(e) list(exception = conditionMessage(e)))
  respond(last, t0, res)
}
