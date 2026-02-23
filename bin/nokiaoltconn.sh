#!/bin/bash


NetDev=$1



ssh -p 940 -oHostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa cli_user@$NetDev
