#!/bin/bash

MESG=$1

git add -A .

wait

git commit -am "$MESG"


git push -u origin master
